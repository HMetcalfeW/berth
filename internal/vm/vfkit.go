package vm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"berth.io/berth/internal/config"
)

const (
	vfkitStopEndpoint      = "http://vfkit/vm/state"
	vfkitStopPayload       = `{"state":"Stop"}`
	socketProbeTimeout     = 200 * time.Millisecond
	maxACPIStopSubTimeout  = 10 * time.Second
	defaultInitialBackoff  = 2 * time.Second
	defaultMaxBackoff      = 30 * time.Second
	defaultHealthyDuration = 60 * time.Second
	maxHTTPBodySnippet     = 1024
)

// HTTPDoer executes an HTTP request (typically over vfkit's Unix control socket).
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// PFReadyFunc verifies host packet-filter readiness conditions.
// When strictPreLease is true (Phase A first boot), only the pre-lease ruleset is accepted.
type PFReadyFunc func(ctx context.Context, strictPreLease bool) error

// ProcessSpec describes a child process invocation with optional UID/GID drop.
type ProcessSpec struct {
	Path       string
	Args       []string
	Credential *syscall.Credential
	Stdout     io.Writer
	Stderr     io.Writer
}

// RunningProcess abstracts a spawned child process for deterministic supervision tests.
type RunningProcess interface {
	PID() int
	Wait() error
	Signal(sig os.Signal) error
	Kill() error
}

// ProcessRunner starts a child process described by ProcessSpec.
type ProcessRunner interface {
	Start(ctx context.Context, spec ProcessSpec) (RunningProcess, error)
}

// ExecProcessRunner implements ProcessRunner via os/exec with SysProcAttr.Credential.
type ExecProcessRunner struct{}

// Start spawns spec.Path with spec.Args, a minimal sanitized environment, and
// optional non-root Credential. It deliberately avoids exec.CommandContext so
// callers retain sole control over graceful ACPI shutdown before SIGTERM/SIGKILL.
func (ExecProcessRunner) Start(ctx context.Context, spec ProcessSpec) (RunningProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !isCleanAbsPath(spec.Path) {
		return nil, fmt.Errorf("process executable %q must be a clean absolute path", spec.Path)
	}
	//nolint:gosec,noctx // spec.Path is validated and pinned by SHA-256; callers manage graceful shutdown
	cmd := exec.Command(spec.Path, spec.Args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Stdout = spec.Stdout
	cmd.Stderr = spec.Stderr
	if spec.Credential != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: spec.Credential}
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %q: %w", spec.Path, err)
	}
	return &execRunningProcess{cmd: cmd}, nil
}

type execRunningProcess struct {
	cmd *exec.Cmd
}

func (p *execRunningProcess) PID() int {
	if p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *execRunningProcess) Wait() error { return p.cmd.Wait() }

func (p *execRunningProcess) Signal(sig os.Signal) error {
	if p.cmd.Process == nil {
		return errors.New("process not started")
	}
	return p.cmd.Process.Signal(sig)
}

func (p *execRunningProcess) Kill() error {
	if p.cmd.Process == nil {
		return errors.New("process not started")
	}
	return p.cmd.Process.Kill()
}

// CredentialFor returns a syscall.Credential dropping privileges to uid and gid.
func CredentialFor(uid, gid uint32) *syscall.Credential {
	return &syscall.Credential{
		Uid:    uid,
		Gid:    gid,
		Groups: []uint32{gid},
	}
}

// VFKitArgs constructs the canonical single-NIC, zero-host-mount vfkit argument vector.
// EFI ",create" and the read-only CIDATA seed ISO are emitted exclusively when phaseA is true.
func VFKitArgs(spec *config.ClusterSpec, paths HostPaths, phaseA bool, seedISO, consoleLog string) ([]string, error) {
	if spec == nil {
		return nil, errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("invalid cluster spec: %w", err)
	}
	if err := paths.Validate(); err != nil {
		return nil, err
	}
	efiArg, resolvedConsole, err := resolveVFKitBootPaths(paths, phaseA, seedISO, consoleLog)
	if err != nil {
		return nil, err
	}
	args := []string{
		"--cpus", strconv.Itoa(spec.VM.CPUs),
		"--memory", strconv.Itoa(spec.VM.MemoryMiB),
		"--bootloader", efiArg,
		"--device", "virtio-blk,path=" + paths.RootDiskPath() + ",deviceId=berth-root",
	}
	for i, vol := range spec.Kubernetes.LocalVolumes {
		volPath := paths.LocalVolumeDiskPath(vol.Name)
		if err := validateVFKitOptionPath("local volume disk", volPath); err != nil {
			return nil, err
		}
		args = append(args, "--device", fmt.Sprintf("virtio-blk,path=%s,deviceId=berth-vol-%d", volPath, i))
	}
	if phaseA {
		args = append(args, "--device", "virtio-blk,path="+seedISO+",readonly,deviceId=berth-seed")
	}
	args = append(args,
		"--device", "virtio-net,nat,mac="+spec.VM.MACAddress,
		"--device", "virtio-serial,logFilePath="+resolvedConsole,
		"--device", "virtio-rng",
		"--restful-uri", "unix://"+paths.VFKitSocketPath(),
	)
	return args, nil
}

func resolveVFKitBootPaths(paths HostPaths, phaseA bool, seedISO, consoleLog string) (efiArg, resolvedConsole string, err error) {
	if err := validateVFKitOptionPath("root disk", paths.RootDiskPath()); err != nil {
		return "", "", err
	}
	if err := validateVFKitOptionPath("vfkit socket", paths.VFKitSocketPath()); err != nil {
		return "", "", err
	}
	if phaseA {
		if err := validateVFKitOptionPath("seed ISO", seedISO); err != nil {
			return "", "", fmt.Errorf("phase A requires valid seed ISO path: %w", err)
		}
		efiPath := paths.PhaseAEFIVarsPath()
		if err := validateVFKitOptionPath("phase A EFI vars", efiPath); err != nil {
			return "", "", err
		}
		efiArg = "efi,variable-store=" + efiPath + ",create"
		if consoleLog == "" {
			consoleLog = paths.PhaseAConsoleLogPath()
		}
	} else {
		if seedISO != "" {
			return "", "", errors.New("seed ISO must not be attached outside Phase A")
		}
		efiPath := paths.EFIVarsPath()
		if err := validateVFKitOptionPath("EFI vars", efiPath); err != nil {
			return "", "", err
		}
		efiArg = "efi,variable-store=" + efiPath
		if consoleLog == "" {
			consoleLog = paths.ConsoleLogPath()
		}
	}
	if err := validateVFKitOptionPath("console log", consoleLog); err != nil {
		return "", "", err
	}
	return efiArg, consoleLog, nil
}

func validateVFKitOptionPath(label, path string) error {
	if !isCleanAbsPath(path) {
		return fmt.Errorf("%s path %q must be a clean absolute path", label, path)
	}
	if hasControlChars(path) || strings.Contains(path, ",") {
		return fmt.Errorf("%s path %q contains forbidden delimiter or control characters", label, path)
	}
	return nil
}

// SocketProbeFunc checks whether a Unix domain socket currently has a live listener.
// Returning nil indicates an active listener; returning unix.ECONNREFUSED indicates a stale socket.
type SocketProbeFunc func(ctx context.Context, sockPath string) error

func defaultUnixSocketProbe(ctx context.Context, sockPath string) error {
	dialer := &net.Dialer{Timeout: socketProbeTimeout}
	conn, err := dialer.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// RemoveStaleSocket verifies via lstat that an existing sockPath is a Unix domain socket
// (S_IFSOCK), refuses to remove symlinks, regular files, or active listeners, and unlinks
// only genuinely stale sockets.
func RemoveStaleSocket(sockPath string) error {
	return RemoveStaleSocketWithProbe(sockPath, defaultUnixSocketProbe)
}

// RemoveStaleSocketWithProbe performs S_IFSOCK verification and stale socket cleanup
// using an injectable listener probe for deterministic testing.
func RemoveStaleSocketWithProbe(sockPath string, probe SocketProbeFunc) error {
	if !isCleanAbsPath(sockPath) {
		return fmt.Errorf("socket path %q must be a clean absolute path", sockPath)
	}
	info, err := os.Lstat(sockPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("lstat socket %q: %w", sockPath, err)
	}
	if info.Mode()&os.ModeType != os.ModeSocket {
		return fmt.Errorf("%w: %q has mode %s", ErrSocketNotUnix, sockPath, info.Mode())
	}
	if probe == nil {
		probe = defaultUnixSocketProbe
	}
	probeErr := probe(context.Background(), sockPath)
	if probeErr == nil {
		return fmt.Errorf("%w: %q", ErrSocketActive, sockPath)
	}
	if !errors.Is(probeErr, unix.ECONNREFUSED) && !errors.Is(probeErr, os.ErrNotExist) {
		return fmt.Errorf("probe socket %q: %w", sockPath, probeErr)
	}
	if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale socket %q: %w", sockPath, err)
	}
	return nil
}

// RequestACPIStop asks a running vfkit instance to trigger graceful ACPI guest shutdown
// via POST /vm/state {"state":"Stop"} over its Unix control socket.
func RequestACPIStop(ctx context.Context, sockPath string, client HTTPDoer) error {
	if client == nil {
		if err := ensureUnixSocketFile(sockPath); err != nil {
			return err
		}
		client = newUnixHTTPClient(sockPath)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, vfkitStopEndpoint, strings.NewReader(vfkitStopPayload))
	if err != nil {
		return fmt.Errorf("build vfkit stop request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("send vfkit ACPI stop request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodySnippet))
		return fmt.Errorf("vfkit ACPI stop returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxHTTPBodySnippet))
	return nil
}

func ensureUnixSocketFile(sockPath string) error {
	if !isCleanAbsPath(sockPath) {
		return fmt.Errorf("socket path %q must be a clean absolute path", sockPath)
	}
	info, err := os.Lstat(sockPath)
	if err != nil {
		return fmt.Errorf("lstat socket %q: %w", sockPath, err)
	}
	if info.Mode()&os.ModeType != os.ModeSocket {
		return fmt.Errorf("%w: %q has mode %s", ErrSocketNotUnix, sockPath, info.Mode())
	}
	return nil
}

func newUnixHTTPClient(sockPath string) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		},
		DisableKeepAlives: true,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are forbidden on vfkit control socket")
		},
	}
}

// RunVFKitOptions configures a single vfkit child invocation.
type RunVFKitOptions struct {
	PhaseA     bool
	SeedISO    string
	ConsoleLog string
	Credential *syscall.Credential
	Stdout     io.Writer
	Stderr     io.Writer
}

// RunVFKit validates binary digests, disk/EFI preconditions, and stale sockets, then
// launches vfkit through runner.
func RunVFKit(
	ctx context.Context,
	runner ProcessRunner,
	spec *config.ClusterSpec,
	paths HostPaths,
	opts RunVFKitOptions,
) (RunningProcess, error) {
	if runner == nil {
		return nil, errors.New("process runner must not be nil")
	}
	args, err := VFKitArgs(spec, paths, opts.PhaseA, opts.SeedISO, opts.ConsoleLog)
	if err != nil {
		return nil, err
	}
	if err := verifyHostBinary("vfkit binary", spec.VM.VFKitPath); err != nil {
		return nil, err
	}
	if spec.VM.VFKitSHA256 != "" {
		if err := VerifyFileSHA256(spec.VM.VFKitPath, spec.VM.VFKitSHA256); err != nil {
			return nil, fmt.Errorf("verify vfkit binary: %w", err)
		}
	}
	if err := verifyVFKitInputFiles(spec, paths, opts.PhaseA, opts.SeedISO); err != nil {
		return nil, err
	}
	if err := RemoveStaleSocket(paths.VFKitSocketPath()); err != nil {
		return nil, err
	}
	return runner.Start(ctx, ProcessSpec{
		Path:       spec.VM.VFKitPath,
		Args:       args,
		Credential: opts.Credential,
		Stdout:     opts.Stdout,
		Stderr:     opts.Stderr,
	})
}

func verifyVFKitInputFiles(spec *config.ClusterSpec, paths HostPaths, phaseA bool, seedISO string) error {
	required := []string{paths.RootDiskPath()}
	for _, vol := range spec.Kubernetes.LocalVolumes {
		required = append(required, paths.LocalVolumeDiskPath(vol.Name))
	}
	if phaseA {
		required = append(required, seedISO)
	} else {
		required = append(required, paths.EFIVarsPath())
	}
	for _, p := range required {
		f, _, err := openRegularNoFollow(p)
		if err != nil {
			return fmt.Errorf("required vfkit input %q unavailable: %w", p, err)
		}
		_ = f.Close()
	}
	return nil
}

// Supervisor implements the berth vm-exec LaunchDaemon parent process.
// It checks stop-requested and vm-inhibit markers, enforces host PF readiness,
// drops privileges for child vfkit, handles SIGTERM via bounded ACPI stop, and
// restarts unexpected exits with bounded exponential backoff.
type Supervisor struct {
	Paths               HostPaths
	Spec                *config.ClusterSpec
	Identity            HostIdentity
	DropPrivileges      bool
	ProcessRunner       ProcessRunner
	HTTPClient          HTTPDoer
	Clock               Clock
	Chown               ChownFunc
	PFReady             PFReadyFunc
	PFReadyTimeout      time.Duration
	PFReadyPollInterval time.Duration
	ShutdownTimeout     time.Duration
	InitialBackoff      time.Duration
	MaxBackoff          time.Duration
	HealthyRunThreshold time.Duration
	MaxRestarts         int
	Signals             <-chan os.Signal
	Stdout              io.Writer
	Stderr              io.Writer
	Logger              *slog.Logger
}

// Run executes the vm-exec supervision loop until cleanly stopped, inhibited, or canceled.
func (s *Supervisor) Run(ctx context.Context) error {
	log := defaultLogger(s.Logger).With("func", "Supervisor.Run")
	if err := s.validate(); err != nil {
		return err
	}
	if reason, blocked := s.checkInhibitOrStop(); blocked {
		log.Info("vm-exec exiting cleanly without starting vfkit", "reason", reason)
		return nil
	}
	return s.superviseLoop(ctx, log)
}

func (s *Supervisor) validate() error {
	if err := s.Paths.Validate(); err != nil {
		return err
	}
	if s.Spec == nil {
		return errors.New("supervisor cluster spec must not be nil")
	}
	if err := s.Spec.Validate(); err != nil {
		return fmt.Errorf("supervisor cluster spec: %w", err)
	}
	if s.ProcessRunner == nil {
		return errors.New("supervisor process runner must not be nil")
	}
	return nil
}

func (s *Supervisor) superviseLoop(ctx context.Context, log *slog.Logger) error {
	backoff := s.initialBackoff()
	restarts := 0
	for {
		if reason, blocked := s.checkInhibitOrStop(); blocked {
			log.Info("vm-exec stopping supervision loop", "reason", reason)
			return nil
		}
		if s.signalPending(ctx) {
			log.Info("vm-exec received shutdown before spawning vfkit")
			return nil
		}
		if err := waitForPFReady(ctx, s.PFReady, false, s.pfReadyTimeout(), s.pfPollInterval(), s.clock(), s.Signals, log); err != nil {
			if errors.Is(err, errShutdownSignaled) || ctx.Err() != nil {
				log.Info("vm-exec received shutdown while waiting for PF readiness")
				return nil
			}
			return err
		}
		startedAt := s.clock().Now()
		stopped, waitErr, err := s.runChildOnce(ctx, log)
		if err != nil {
			return err
		}
		if stopped {
			return nil
		}
		if reason, blocked := s.checkInhibitOrStop(); blocked {
			log.Info("vfkit exited cleanly under stop or inhibit marker", "reason", reason)
			return nil
		}
		runDuration := s.clock().Now().Sub(startedAt)
		if runDuration >= s.healthyThreshold() {
			restarts = 0
		}
		restarts++
		log.Warn("vfkit exited unexpectedly; scheduling respawn", "err", waitErr, "attempt", restarts, "backoff", backoff)
		if s.MaxRestarts > 0 && restarts >= s.MaxRestarts {
			return fmt.Errorf("vfkit exceeded max restarts (%d): %w", s.MaxRestarts, waitErr)
		}
		backoff = s.nextBackoff(backoff, runDuration)
		if aborted := s.waitBackoff(ctx, backoff); aborted {
			log.Info("vm-exec shutdown received during respawn backoff")
			return nil
		}
	}
}

func (s *Supervisor) runChildOnce(ctx context.Context, log *slog.Logger) (stopped bool, waitErr, startErr error) {
	if err := ensureOwnedDir(dirCustody{
		path: s.Paths.VMRunDir, perm: 0o700, uid: s.Identity.ServiceUID, gid: s.Identity.WheelGID,
	}, s.Chown); err != nil {
		return false, nil, err
	}
	if err := ensureConsoleLogFile(s.Paths.ConsoleLogPath(), s.Identity, s.Chown); err != nil {
		return false, nil, err
	}
	var cred *syscall.Credential
	if s.DropPrivileges {
		cred = CredentialFor(s.Identity.ServiceUID, s.Identity.ServiceGID)
	}
	proc, err := RunVFKit(ctx, s.ProcessRunner, s.Spec, s.Paths, RunVFKitOptions{
		PhaseA:     false,
		ConsoleLog: s.Paths.ConsoleLogPath(),
		Credential: cred,
		Stdout:     s.Stdout,
		Stderr:     s.Stderr,
	})
	if err != nil {
		return false, nil, err
	}
	log.Info("started vfkit child", "pid", proc.PID())
	doneCh := make(chan error, 1)
	go func() { doneCh <- proc.Wait() }()

	select {
	case err := <-doneCh:
		return false, err, nil
	case sig := <-s.Signals:
		log.Info("received signal; initiating bounded guest ACPI shutdown", "signal", sig)
		s.gracefulShutdown(proc, doneCh, log)
		return true, nil, nil
	case <-ctx.Done():
		log.Info("context canceled; initiating bounded guest ACPI shutdown")
		s.gracefulShutdown(proc, doneCh, log)
		return true, nil, nil
	}
}

func ensureConsoleLogFile(logPath string, ids HostIdentity, chown ChownFunc) error {
	info, err := os.Lstat(logPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
		fd, openErr := unix.Open(logPath, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if openErr != nil {
			return fmt.Errorf("create console log %q: %w", logPath, openErr)
		}
		if closeErr := unix.Close(fd); closeErr != nil {
			return fmt.Errorf("close console log %q: %w", logPath, closeErr)
		}
	case err != nil:
		return fmt.Errorf("lstat console log %q: %w", logPath, err)
	default:
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("console log %q must be a regular file", logPath)
		}
	}
	return applyFileCustody(logPath, 0o600, ids.ServiceUID, ids.WheelGID, chown)
}

func (s *Supervisor) gracefulShutdown(proc RunningProcess, doneCh <-chan error, log *slog.Logger) {
	timeout := s.shutdownTimeout()
	deadline := s.clock().Now().Add(timeout)
	stopCtx, cancel := context.WithTimeout(context.Background(), acpiStopSubTimeout(timeout))
	defer cancel()
	if err := RequestACPIStop(stopCtx, s.Paths.VFKitSocketPath(), s.HTTPClient); err != nil {
		log.Warn("vfkit ACPI stop failed; signaling child directly", "err", err)
		_ = proc.Signal(unix.SIGTERM)
	}
	select {
	case err := <-doneCh:
		log.Info("vfkit exited during graceful shutdown", "err", err)
		return
	default:
	}
	remaining := max(deadline.Sub(s.clock().Now()), 0)
	sleepCtx, cancelSleep := context.WithCancel(context.Background())
	defer cancelSleep()
	timeoutCh := make(chan struct{})
	go func() {
		_ = s.clock().Sleep(sleepCtx, remaining)
		close(timeoutCh)
	}()
	select {
	case err := <-doneCh:
		cancelSleep()
		<-timeoutCh
		log.Info("vfkit exited during graceful shutdown", "err", err)
		return
	case <-timeoutCh:
		log.Warn("vfkit did not exit within shutdown timeout; forcing SIGKILL", "timeout", timeout)
		_ = proc.Kill()
		waitErr := <-doneCh
		log.Info("vfkit exited after SIGKILL", "err", waitErr)
	}
}

func acpiStopSubTimeout(total time.Duration) time.Duration {
	sub := min(maxACPIStopSubTimeout, total/4)
	if sub <= 0 {
		return total
	}
	return sub
}

func (s *Supervisor) checkInhibitOrStop() (string, bool) {
	if markerExists(s.Paths.VMInhibitPath()) {
		return "vm-inhibit", true
	}
	if markerExists(s.Paths.StopRequestedPath()) {
		return "stop-requested", true
	}
	return "", false
}

func (s *Supervisor) signalPending(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	select {
	case <-s.Signals:
		return true
	default:
		return false
	}
}

func (s *Supervisor) waitBackoff(ctx context.Context, d time.Duration) bool {
	return sleepWithSignals(ctx, s.clock(), s.Signals, d) != nil
}

func (s *Supervisor) nextBackoff(cur, runDuration time.Duration) time.Duration {
	if runDuration >= s.healthyThreshold() {
		return s.initialBackoff()
	}
	next := cur * 2
	maxB := s.maxBackoff()
	if next > maxB {
		return maxB
	}
	return next
}

func (s *Supervisor) clock() Clock {
	if s.Clock != nil {
		return s.Clock
	}
	return RealClock{}
}

func (s *Supervisor) pfReadyTimeout() time.Duration {
	if s.PFReadyTimeout > 0 {
		return s.PFReadyTimeout
	}
	return DefaultPFReadyTimeout
}

func (s *Supervisor) pfPollInterval() time.Duration {
	if s.PFReadyPollInterval > 0 {
		return s.PFReadyPollInterval
	}
	return defaultPollPeriod
}

func (s *Supervisor) shutdownTimeout() time.Duration {
	if s.ShutdownTimeout > 0 {
		return s.ShutdownTimeout
	}
	return DefaultShutdownTimeout
}

func (s *Supervisor) initialBackoff() time.Duration {
	if s.InitialBackoff > 0 {
		return s.InitialBackoff
	}
	return defaultInitialBackoff
}

func (s *Supervisor) maxBackoff() time.Duration {
	if s.MaxBackoff > 0 {
		return s.MaxBackoff
	}
	return defaultMaxBackoff
}

func (s *Supervisor) healthyThreshold() time.Duration {
	if s.HealthyRunThreshold > 0 {
		return s.HealthyRunThreshold
	}
	return defaultHealthyDuration
}

var errShutdownSignaled = errors.New("shutdown signal received")

func sleepWithSignals(ctx context.Context, clk Clock, signals <-chan os.Signal, d time.Duration) error {
	if signals == nil {
		return clk.Sleep(ctx, d)
	}
	select {
	case <-signals:
		return errShutdownSignaled
	default:
	}
	sleepCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var sleepErr error
	done := make(chan struct{})
	go func() {
		sleepErr = clk.Sleep(sleepCtx, d)
		close(done)
	}()
	select {
	case <-done:
		return sleepErr
	case <-signals:
		cancel()
		<-done
		return errShutdownSignaled
	}
}

func waitForPFReady(
	ctx context.Context,
	check PFReadyFunc,
	strictPreLease bool,
	timeout, poll time.Duration,
	clk Clock,
	signals <-chan os.Signal,
	log *slog.Logger,
) error {
	if check == nil {
		return fmt.Errorf("%w: no PF readiness checker configured", ErrPFNotReady)
	}
	deadline := clk.Now().Add(timeout)
	var lastErr error
	for {
		select {
		case <-signals:
			return errShutdownSignaled
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", ErrPFNotReady, ctx.Err())
		default:
		}
		err := check(ctx, strictPreLease)
		if err == nil {
			log.Debug("host PF readiness confirmed", "strictPreLease", strictPreLease)
			return nil
		}
		lastErr = err
		if !clk.Now().Before(deadline) {
			return fmt.Errorf("%w (strictPreLease=%t): %w", ErrPFNotReady, strictPreLease, lastErr)
		}
		if err := sleepWithSignals(ctx, clk, signals, poll); err != nil {
			if errors.Is(err, errShutdownSignaled) {
				return err
			}
			return fmt.Errorf("%w: %w", ErrPFNotReady, err)
		}
	}
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// markerExists fails closed: any Lstat error other than os.ErrNotExist is treated
// as if the protective marker (such as vm-inhibit) is present.
func markerExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil || !errors.Is(err, os.ErrNotExist)
}
