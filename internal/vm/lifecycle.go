package vm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"berth.io/berth/internal/config"
)

const (
	lsofPath               = "/usr/sbin/lsof"
	pkillPath              = "/usr/bin/pkill"
	defaultForceStopGrace  = 30 * time.Second
	phaseAKillGraceTimeout = 5 * time.Second
)

// OpenFDsCheckFunc reports whether any host process still holds an open descriptor
// on any of the listed disk image paths.
type OpenFDsCheckFunc func(ctx context.Context, paths []string) (bool, error)

// CloseIngressFunc executes normal (non-force) ingress closure across guest and host.
type CloseIngressFunc func(ctx context.Context) error

// ReconcileClosedPFFunc reconciles host pf into its closed-ingress state without guest SSH.
type ReconcileClosedPFFunc func(ctx context.Context) error

// KillVFKitFunc forcibly terminates a lingering vfkit process during destroy --force.
type KillVFKitFunc func(ctx context.Context) error

// FchownFunc sets numeric ownership on an open file descriptor.
type FchownFunc func(fd int, uid, gid int) error

// Controller orchestrates VM provisioning, start, stop, and destruction with
// injectable host boundaries for deterministic unit testing.
type Controller struct {
	Paths             HostPaths
	CmdRunner         CmdRunner
	ProcessRunner     ProcessRunner
	HTTPClient        HTTPDoer
	Clock             Clock
	Statfs            StatfsFunc
	Stat              StatFunc
	Chown             ChownFunc
	Fchown            FchownFunc
	LookupIdentity    LookupIdentityFunc
	PFReady           PFReadyFunc
	HasOpenDiskFDs    OpenFDsCheckFunc
	CloseIngress      CloseIngressFunc
	ReconcileClosedPF ReconcileClosedPFFunc
	KillVFKit         KillVFKitFunc
	DropPrivileges    bool
	Logger            *slog.Logger
}

// NewController returns a Controller configured with production macOS host defaults.
func NewController(paths HostPaths, logger *slog.Logger) *Controller {
	runner := ExecCmdRunner{}
	return &Controller{
		Paths:          paths,
		CmdRunner:      runner,
		ProcessRunner:  ExecProcessRunner{},
		Clock:          RealClock{},
		Statfs:         unix.Statfs,
		Stat:           unix.Stat,
		Chown:          os.Chown,
		Fchown:         unix.Fchown,
		LookupIdentity: DefaultLookupIdentity,
		HasOpenDiskFDs: defaultOpenFDsChecker(runner),
		KillVFKit:      defaultVFKitKiller(runner),
		DropPrivileges: true,
		Logger:         logger,
	}
}

func defaultOpenFDsChecker(runner CmdRunner) OpenFDsCheckFunc {
	return func(ctx context.Context, diskPaths []string) (bool, error) {
		return DefaultHasOpenDiskFDs(ctx, runner, diskPaths)
	}
}

func defaultVFKitKiller(runner CmdRunner) KillVFKitFunc {
	return func(ctx context.Context) error {
		return DefaultKillVFKit(ctx, runner)
	}
}

// UpPhaseAOptions configures Phase A provisioning and transition to Phase B daemons.
type UpPhaseAOptions struct {
	SourceRawImagePath string
	TarballPath        string
	ImageSHA256        string
	PhaseAInputs       PhaseAInputs
	OnPhaseAVerified   func(ctx context.Context) error
	Timeout            time.Duration
	PollInterval       time.Duration
	PFReadyTimeout     time.Duration
	MinFreeSpaceBytes  uint64
	SkipUserProvision  bool
}

// StopOptions configures graceful VM shutdown via stop-requested and vfkit ACPI stop.
type StopOptions struct {
	Timeout      time.Duration
	PollInterval time.Duration
	DiskPaths    []string
}

// DestroyOptions configures normal or host-only emergency VM destruction.
type DestroyOptions struct {
	Force         bool
	QuarantineDir string
	StopTimeout   time.Duration
	PollInterval  time.Duration
}

// DefaultHasOpenDiskFDs checks via /usr/sbin/lsof -t -w whether any process holds
// an open file descriptor on any existing path in diskPaths. Only exit code 1 with
// no numeric PID output is treated as zero holders; all other errors fail closed.
func DefaultHasOpenDiskFDs(ctx context.Context, runner CmdRunner, diskPaths []string) (bool, error) {
	if runner == nil {
		return false, errors.New("command runner is required to inspect open file descriptors")
	}
	existing := make([]string, 0, len(diskPaths))
	for _, p := range diskPaths {
		if pathExists(p) {
			existing = append(existing, p)
		}
	}
	if len(existing) == 0 {
		return false, nil
	}
	args := append([]string{"-t", "-w", "--"}, existing...)
	out, err := runner.Run(ctx, lsofPath, args...)
	hasPIDs := hasNumericPIDLine(out)
	if err == nil {
		return hasPIDs, nil
	}
	var ec interface{ ExitCode() int }
	if errors.As(err, &ec) && ec.ExitCode() == 1 {
		if hasPIDs {
			return true, nil
		}
		if strings.TrimSpace(string(out)) == "" {
			return false, nil
		}
	}
	return false, fmt.Errorf("lsof check failed: %w: %s", err, strings.TrimSpace(string(out)))
}

func hasNumericPIDLine(out []byte) bool {
	for line := range strings.SplitSeq(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if pid, err := strconv.Atoi(trimmed); err == nil && pid > 0 {
			return true
		}
	}
	return false
}

// DefaultKillVFKit sends SIGKILL strictly to vfkit processes owned by _berth.
// Only exit code 0 or exit code 1 with empty output (no matching process) succeeds.
func DefaultKillVFKit(ctx context.Context, runner CmdRunner) error {
	if runner == nil {
		return errors.New("command runner is required to kill vfkit")
	}
	out, err := runner.Run(ctx, pkillPath, "-KILL", "-u", DefaultServiceUser, "-x", "vfkit")
	if err == nil {
		return nil
	}
	var ec interface{ ExitCode() int }
	if errors.As(err, &ec) && ec.ExitCode() == 1 && strings.TrimSpace(string(out)) == "" {
		return nil
	}
	return fmt.Errorf("pkill vfkit failed: %w: %s", err, strings.TrimSpace(string(out)))
}

// UpPhaseA executes preflight checks, custody setup, canonical spec persistence,
// isolated Phase A one-shot provisioning, EFI installation, optional pre-promotion
// hook, and Phase B launchd startup.
func (c *Controller) UpPhaseA(ctx context.Context, spec *config.ClusterSpec, opts UpPhaseAOptions) error {
	log := defaultLogger(c.Logger).With("func", "Controller.UpPhaseA")
	if err := c.validateUpPhaseA(spec, opts); err != nil {
		return err
	}
	ids, err := c.preparePhaseAHost(ctx, spec, opts, log)
	if err != nil {
		return err
	}
	if err := c.runPhaseABoot(ctx, spec, opts, ids, log); err != nil {
		return err
	}
	if opts.OnPhaseAVerified != nil {
		if err := opts.OnPhaseAVerified(ctx); err != nil {
			return fmt.Errorf("phase A post-verification hook failed: %w", err)
		}
	}
	return c.promotePhaseB(ctx, log)
}

func (c *Controller) validateUpPhaseA(spec *config.ClusterSpec, opts UpPhaseAOptions) error {
	if err := c.Paths.Validate(); err != nil {
		return err
	}
	if spec == nil {
		return errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return fmt.Errorf("invalid cluster spec: %w", err)
	}
	if err := ValidatePhaseAInputs(opts.PhaseAInputs); err != nil {
		return err
	}
	if err := c.validateUpSourceImage(opts); err != nil {
		return err
	}
	if markerExists(c.Paths.VMInhibitPath()) {
		return fmt.Errorf("%w: %s already exists (run berth destroy --force first)",
			ErrVMInhibited, c.Paths.VMInhibitPath())
	}
	if err := c.ensureNoExistingCluster(spec); err != nil {
		return err
	}
	return c.validateUpHostPreflight(spec, opts)
}

func (c *Controller) validateUpSourceImage(opts UpPhaseAOptions) error {
	hasRaw := opts.SourceRawImagePath != ""
	hasTar := opts.TarballPath != ""
	if hasRaw == hasTar {
		return errors.New("exactly one of SourceRawImagePath or TarballPath must be provided")
	}
	if opts.ImageSHA256 == "" {
		return errors.New("ImageSHA256 is required to verify guest image integrity")
	}
	srcPath := opts.SourceRawImagePath
	if hasTar {
		srcPath = opts.TarballPath
	}
	if err := VerifyFileSHA256(srcPath, opts.ImageSHA256); err != nil {
		return fmt.Errorf("verify guest image digest: %w", err)
	}
	return nil
}

func (c *Controller) ensureNoExistingCluster(spec *config.ClusterSpec) error {
	existing := append([]string{c.Paths.RootDiskPath(), c.Paths.EFIVarsPath()}, c.specVolumePaths(spec)...)
	for _, p := range existing {
		if markerExists(p) {
			return fmt.Errorf("existing VM artifact %q found; run berth destroy before berth up", p)
		}
	}
	return nil
}

func (c *Controller) validateUpHostPreflight(spec *config.ClusterSpec, opts UpPhaseAOptions) error {
	minFree := opts.MinFreeSpaceBytes
	if minFree == 0 {
		minFree = MinFreeSpaceBytes
	}
	if _, err := CheckFreeSpace(c.Paths.StateDir, minFree, c.Statfs); err != nil {
		return err
	}
	if err := verifyHostBinary("vfkit binary", spec.VM.VFKitPath); err != nil {
		return err
	}
	if spec.VM.VFKitSHA256 != "" {
		if err := VerifyFileSHA256(spec.VM.VFKitPath, spec.VM.VFKitSHA256); err != nil {
			return fmt.Errorf("verify vfkit binary: %w", err)
		}
	}
	return nil
}

func (c *Controller) preparePhaseAHost(
	ctx context.Context,
	spec *config.ClusterSpec,
	opts UpPhaseAOptions,
	log *slog.Logger,
) (HostIdentity, error) {
	ids, err := c.resolveHostIdentity(ctx, opts.SkipUserProvision, log)
	if err != nil {
		return HostIdentity{}, err
	}
	if err := EnsureHostDirs(c.Paths, ids, c.Chown, log); err != nil {
		return HostIdentity{}, err
	}
	canonicalSpec, err := spec.MarshalCanonicalJSON()
	if err != nil {
		return HostIdentity{}, err
	}
	if err := WriteFileAtomicOwned(c.Paths.ClusterSpecPath(), canonicalSpec, 0o600, ids.RootUID, ids.WheelGID, c.Chown); err != nil {
		return HostIdentity{}, fmt.Errorf("persist canonical cluster spec: %w", err)
	}
	if err := WriteFileAtomicOwned(c.Paths.VMInhibitPath(), []byte("phase-a\n"), 0o600, ids.RootUID, ids.WheelGID, c.Chown); err != nil {
		return HostIdentity{}, fmt.Errorf("write vm-inhibit before Phase A: %w", err)
	}
	if err := UnloadLaunchDaemons(ctx, c.CmdRunner, []string{ServiceLabelVM, ServiceLabelWG}, true, log); err != nil {
		return HostIdentity{}, err
	}
	if err := InstallLaunchDaemons(c.Paths, ids, c.Chown); err != nil {
		return HostIdentity{}, err
	}
	if err := BootstrapLaunchDaemon(ctx, c.CmdRunner, c.Paths, ServiceLabelPF, log); err != nil {
		return HostIdentity{}, err
	}
	return ids, nil
}

func (c *Controller) preparePhaseADisks(
	ctx context.Context,
	spec *config.ClusterSpec,
	opts UpPhaseAOptions,
	ids HostIdentity,
) error {
	if opts.TarballPath != "" {
		extractDir := filepath.Join(c.Paths.PhaseADir, "extract")
		if err := os.MkdirAll(extractDir, 0o700); err != nil {
			return fmt.Errorf("create Phase A extract dir: %w", err)
		}
		defer func() { _ = os.RemoveAll(extractDir) }()
		extracted, err := ExtractRawImageFromTarballVerified(ctx, opts.TarballPath, extractDir, opts.ImageSHA256)
		if err != nil {
			return err
		}
		if err := PrepareRootDisk(extracted, c.Paths.RootDiskPath(), spec.VM.RootDiskGiB, ids, c.Chown); err != nil {
			return err
		}
	} else {
		if err := PrepareRootDiskVerified(opts.SourceRawImagePath, c.Paths.RootDiskPath(), opts.ImageSHA256, spec.VM.RootDiskGiB, ids, c.Chown); err != nil {
			return err
		}
	}
	for _, vol := range spec.Kubernetes.LocalVolumes {
		dst := c.Paths.LocalVolumeDiskPath(vol.Name)
		if err := PrepareLocalVolumeDisk(dst, vol.SizeGiB, ids, c.Chown); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) runPhaseABoot(
	ctx context.Context,
	spec *config.ClusterSpec,
	opts UpPhaseAOptions,
	ids HostIdentity,
	log *slog.Logger,
) error {
	if err := PreparePhaseADir(c.Paths, ids, c.Chown); err != nil {
		return err
	}
	defer func() { _ = CleanupPhaseADir(c.Paths) }()

	if err := c.preparePhaseADisks(ctx, spec, opts, ids); err != nil {
		return err
	}
	if err := c.stagePhaseASeed(ctx, spec, opts.PhaseAInputs, ids); err != nil {
		return err
	}
	if err := c.waitPhaseAPFReady(ctx, opts, log); err != nil {
		return err
	}
	var cred *syscall.Credential
	if c.DropPrivileges {
		cred = CredentialFor(ids.ServiceUID, ids.ServiceGID)
	}
	proc, err := RunVFKit(ctx, c.ProcessRunner, spec, c.Paths, RunVFKitOptions{
		PhaseA:     true,
		SeedISO:    c.Paths.PhaseASeedISOPath(),
		ConsoleLog: c.Paths.PhaseAConsoleLogPath(),
		Credential: cred,
	})
	if err != nil {
		return err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultPhaseATimeout
	}
	if err := c.waitPhaseAProcess(ctx, proc, timeout, log); err != nil {
		c.preservePhaseAFailureLog(ids, log)
		return err
	}
	return c.verifyAndInstallPhaseA(ctx, spec, opts, ids, log)
}

func (c *Controller) waitPhaseAPFReady(ctx context.Context, opts UpPhaseAOptions, log *slog.Logger) error {
	pfTimeout := opts.PFReadyTimeout
	if pfTimeout <= 0 {
		pfTimeout = DefaultPFReadyTimeout
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = defaultPollPeriod
	}
	return waitForPFReady(ctx, c.PFReady, true, pfTimeout, poll, c.clock(), nil, log)
}

func (c *Controller) verifyAndInstallPhaseA(
	ctx context.Context,
	spec *config.ClusterSpec,
	opts UpPhaseAOptions,
	ids HostIdentity,
	log *slog.Logger,
) error {
	ok, err := CheckConsoleNonce(c.Paths.PhaseAConsoleLogPath(), opts.PhaseAInputs.CompletionNonce)
	if err != nil || !ok {
		c.preservePhaseAFailureLog(ids, log)
		if err != nil {
			return fmt.Errorf("read Phase A console log: %w", err)
		}
		return fmt.Errorf("%w: inspect %s", ErrPhaseANonceMissing, c.Paths.PhaseAFailedLogPath())
	}
	if err := c.waitForDiskRelease(ctx, c.specDiskPaths(spec), phaseAKillGraceTimeout, opts.PollInterval); err != nil {
		return fmt.Errorf("phase A disks still open after exit: %w", err)
	}
	if err := CopyFileAtomicOwned(c.Paths.PhaseAEFIVarsPath(), c.Paths.EFIVarsPath(), 0o600, ids.ServiceUID, ids.WheelGID, c.Chown); err != nil {
		return fmt.Errorf("install Phase A EFI variable store: %w", err)
	}
	return CleanupPhaseADir(c.Paths)
}

func (c *Controller) stagePhaseASeed(
	ctx context.Context,
	spec *config.ClusterSpec,
	in PhaseAInputs,
	ids HostIdentity,
) error {
	metaData, err := RenderPhaseAMetaData(spec, in.CompletionNonce)
	if err != nil {
		return err
	}
	userData, err := RenderPhaseAUserData(spec, in)
	if err != nil {
		return err
	}
	if err := BuildCIDATAISO(ctx, c.CmdRunner, c.Paths.PhaseASeedDir(), c.Paths.PhaseASeedISOPath(), metaData, userData, ids, c.Chown); err != nil {
		return err
	}
	return WriteFileAtomicOwned(c.Paths.PhaseAConsoleLogPath(), nil, 0o600, ids.ServiceUID, ids.WheelGID, c.Chown)
}

func (c *Controller) waitPhaseAProcess(ctx context.Context, proc RunningProcess, timeout time.Duration, log *slog.Logger) error {
	doneCh := make(chan error, 1)
	go func() { doneCh <- proc.Wait() }()

	timerCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var sleepErr error
	timeoutCh := make(chan struct{})
	go func() {
		sleepErr = c.clock().Sleep(timerCtx, timeout)
		close(timeoutCh)
	}()

	select {
	case waitErr := <-doneCh:
		cancel()
		<-timeoutCh
		if waitErr != nil {
			return fmt.Errorf("phase A vfkit exited with error: %w", waitErr)
		}
		return nil
	case <-timeoutCh:
		log.Warn("phase A deadline or context expired; terminating vfkit", "timeout", timeout, "err", sleepErr)
		c.terminateProcess(proc, doneCh, log)
		if ctx.Err() != nil {
			return fmt.Errorf("phase A canceled: %w", ctx.Err())
		}
		return fmt.Errorf("%w: phase A exceeded %s deadline", ErrPhaseANonceMissing, timeout)
	}
}

func (c *Controller) terminateProcess(proc RunningProcess, doneCh <-chan error, log *slog.Logger) {
	_ = proc.Signal(unix.SIGTERM)
	sleepCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	graceCh := make(chan struct{})
	go func() {
		_ = c.clock().Sleep(sleepCtx, phaseAKillGraceTimeout)
		close(graceCh)
	}()
	select {
	case waitErr := <-doneCh:
		cancel()
		<-graceCh
		log.Debug("phase A vfkit exited after SIGTERM", "err", waitErr)
		return
	case <-graceCh:
		_ = proc.Kill()
		waitErr := <-doneCh
		log.Debug("phase A vfkit exited after SIGKILL", "err", waitErr)
	}
}

func (c *Controller) preservePhaseAFailureLog(ids HostIdentity, log *slog.Logger) {
	info, err := os.Lstat(c.Paths.PhaseAConsoleLogPath())
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return
	}
	if err := CopyFileAtomicOwned(c.Paths.PhaseAConsoleLogPath(), c.Paths.PhaseAFailedLogPath(), 0o600, ids.RootUID, ids.WheelGID, c.Chown); err != nil {
		log.Warn("unable to preserve Phase A failure console log", "err", err)
	}
}

func (c *Controller) promotePhaseB(ctx context.Context, log *slog.Logger) error {
	if err := os.Remove(c.Paths.VMInhibitPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear vm-inhibit after Phase A: %w", err)
	}
	if err := os.Remove(c.Paths.StopRequestedPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear stop-requested after Phase A: %w", err)
	}
	if err := BootstrapLaunchDaemon(ctx, c.CmdRunner, c.Paths, ServiceLabelWG, log); err != nil {
		return err
	}
	return BootstrapLaunchDaemon(ctx, c.CmdRunner, c.Paths, ServiceLabelVM, log)
}

// Stop writes stop-requested, issues a graceful ACPI stop over vfkit.sock when present,
// and waits until zero open file descriptors remain on VM disks.
func (c *Controller) Stop(ctx context.Context, opts StopOptions) error {
	log := defaultLogger(c.Logger).With("func", "Controller.Stop")
	if err := c.Paths.Validate(); err != nil {
		return err
	}
	if err := ensureOwnedDir(dirCustody{path: c.Paths.RootRunDir, perm: 0o700, uid: 0, gid: 0}, c.Chown); err != nil {
		return fmt.Errorf("prepare root run dir: %w", err)
	}
	if err := WriteFileAtomic(c.Paths.StopRequestedPath(), []byte("stop\n"), 0o600); err != nil {
		return fmt.Errorf("write stop-requested: %w", err)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultShutdownTimeout
	}
	deadline := c.clock().Now().Add(timeout)
	if pathExists(c.Paths.VFKitSocketPath()) || c.HTTPClient != nil {
		stopCtx, cancel := context.WithTimeout(ctx, acpiStopSubTimeout(timeout))
		err := RequestACPIStop(stopCtx, c.Paths.VFKitSocketPath(), c.HTTPClient)
		cancel()
		if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, unix.ECONNREFUSED) {
			return fmt.Errorf("request graceful VM stop: %w", err)
		}
		if errors.Is(err, unix.ECONNREFUSED) {
			log.Debug("vfkit socket refused connection; verifying disk handles released")
		}
	}
	diskPaths := opts.DiskPaths
	if len(diskPaths) == 0 {
		diskPaths = c.discoverDiskPaths()
	}
	if err := c.waitForDiskReleaseUntil(ctx, diskPaths, deadline, opts.PollInterval, timeout); err != nil {
		return err
	}
	log.Info("stopped VM cleanly with zero open disk descriptors")
	return nil
}

// Start verifies vm-inhibit is absent and required disk/EFI artifacts exist, clears
// stop-requested, and starts io.berth.vm without altering ingress.open.
func (c *Controller) Start(ctx context.Context) error {
	log := defaultLogger(c.Logger).With("func", "Controller.Start")
	if err := c.Paths.Validate(); err != nil {
		return err
	}
	if markerExists(c.Paths.VMInhibitPath()) {
		return fmt.Errorf("%w: %s is present", ErrVMInhibited, c.Paths.VMInhibitPath())
	}
	for _, required := range []string{c.Paths.RootDiskPath(), c.Paths.EFIVarsPath()} {
		f, _, err := openRegularNoFollow(required)
		if err != nil {
			return fmt.Errorf("cannot start VM without %q: %w", required, err)
		}
		_ = f.Close()
	}
	if err := os.Remove(c.Paths.StopRequestedPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stop-requested: %w", err)
	}
	return BootstrapLaunchDaemon(ctx, c.CmdRunner, c.Paths, ServiceLabelVM, log)
}

// Destroy writes persistent vm-inhibit FIRST, stops/disables VM and WG services,
// wipes state keys/markers, retires disks (unlinking or moving atomically into a
// same-filesystem --quarantine-dir), and clears vm-inhibit ONLY after retirement succeeds.
// With opts.Force=true it runs 100% host-only with zero guest SSH dependency.
func (c *Controller) Destroy(ctx context.Context, opts DestroyOptions) error {
	log := defaultLogger(c.Logger).With("func", "Controller.Destroy")
	if err := c.Paths.Validate(); err != nil {
		return err
	}
	if opts.Force && c.ReconcileClosedPF == nil {
		return errors.New("destroy --force requires ReconcileClosedPF to close host packet filter fail-closed")
	}
	if opts.QuarantineDir != "" {
		if err := c.prepareQuarantineDir(opts.QuarantineDir); err != nil {
			return err
		}
	}
	if pathExists(c.Paths.StateDir) {
		if err := WriteFileAtomic(c.Paths.VMInhibitPath(), []byte("destroy\n"), 0o600); err != nil {
			return fmt.Errorf("write vm-inhibit before destroy: %w", err)
		}
	}
	if !opts.Force && c.CloseIngress != nil {
		if err := c.CloseIngress(ctx); err != nil {
			return fmt.Errorf("close ingress before destroy: %w", err)
		}
	}
	if err := c.stopServicesForDestroy(ctx, opts, log); err != nil {
		return err
	}
	if err := c.retireVMArtifacts(opts.QuarantineDir); err != nil {
		return err
	}
	if remaining := c.discoverRetireTargets(); len(remaining) > 0 {
		return fmt.Errorf("vm artifacts remain after retirement: %v", remaining)
	}
	if err := c.wipeStateArtifacts(); err != nil {
		return err
	}
	if err := c.syncDestroyDirs(opts.QuarantineDir); err != nil {
		return err
	}
	if err := os.Remove(c.Paths.VMInhibitPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear vm-inhibit after destroy: %w", err)
	}
	log.Info("destroyed VM artifacts cleanly", "force", opts.Force, "quarantineDir", opts.QuarantineDir)
	return nil
}

func (c *Controller) syncDestroyDirs(quarantineDir string) error {
	dirs := []string{c.Paths.VMDir(), c.Paths.StateDir}
	if quarantineDir != "" {
		dirs = append(dirs, quarantineDir)
	}
	for _, d := range dirs {
		if !pathExists(d) {
			continue
		}
		if err := syncDir(d); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) prepareQuarantineDir(quarantineDir string) error {
	if !isCleanAbsPath(quarantineDir) || hasControlChars(quarantineDir) {
		return fmt.Errorf("quarantine directory %q must be a clean absolute path", quarantineDir)
	}
	vmAnchor, err := nearestExistingPath(c.Paths.VMDir())
	if err != nil {
		return fmt.Errorf("resolve VM filesystem anchor: %w", err)
	}
	info, err := lstatPathFunc(quarantineDir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		qAnchor, ancErr := nearestExistingPath(quarantineDir)
		if ancErr != nil {
			return fmt.Errorf("resolve quarantine filesystem anchor: %w", ancErr)
		}
		if err := c.requireSameFS(vmAnchor, qAnchor); err != nil {
			return err
		}
		if mkErr := os.MkdirAll(quarantineDir, 0o700); mkErr != nil {
			return fmt.Errorf("create quarantine dir %q: %w", quarantineDir, mkErr)
		}
		info, err = lstatPathFunc(quarantineDir)
		if err != nil {
			return fmt.Errorf("lstat created quarantine dir %q: %w", quarantineDir, err)
		}
	case err != nil:
		return fmt.Errorf("lstat quarantine dir %q: %w", quarantineDir, err)
	}
	if err := validateQuarantineDirCustody(quarantineDir, info); err != nil {
		return err
	}
	return c.requireSameFS(vmAnchor, quarantineDir)
}

func validateQuarantineDirCustody(quarantineDir string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("quarantine path %q must be a real directory", quarantineDir)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("quarantine directory %q must not be group or world writable (mode %04o)",
			quarantineDir, info.Mode().Perm())
	}
	if getEUIDFunc() == 0 {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return fmt.Errorf("quarantine directory %q must be owned by root (uid 0)", quarantineDir)
		}
	}
	return nil
}

func (c *Controller) requireSameFS(pathA, pathB string) error {
	same, err := SameFilesystemWithStat(pathA, pathB, c.Stat)
	if err != nil {
		return err
	}
	if !same {
		return fmt.Errorf("%w (%w): %q and %q are on different filesystems",
			ErrCrossDeviceQuarantine, unix.EXDEV, pathA, pathB)
	}
	return nil
}

func (c *Controller) stopServicesForDestroy(ctx context.Context, opts DestroyOptions, log *slog.Logger) error {
	for _, p := range []string{c.Paths.IngressOpenPath(), c.Paths.K8sAPICAPath()} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %q: %w", p, err)
		}
	}
	if pathExists(c.Paths.RootRunDir) {
		if err := WriteFileAtomic(c.Paths.StopRequestedPath(), []byte("destroy\n"), 0o600); err != nil {
			return fmt.Errorf("write stop-requested during destroy: %w", err)
		}
	}
	if c.CmdRunner != nil {
		if err := UnloadLaunchDaemons(ctx, c.CmdRunner, []string{ServiceLabelVM, ServiceLabelWG}, true, log); err != nil {
			if !opts.Force {
				return err
			}
			log.Warn("launch daemon unload failed under --force; continuing host-only destruction", "err", err)
		}
	}
	if opts.Force {
		if err := c.ReconcileClosedPF(ctx); err != nil {
			return fmt.Errorf("reconcile closed host pf: %w", err)
		}
	}
	return c.haltVMForDestroy(ctx, opts, log)
}

func (c *Controller) haltVMForDestroy(ctx context.Context, opts DestroyOptions, log *slog.Logger) error {
	timeout := opts.StopTimeout
	if timeout <= 0 {
		if opts.Force {
			timeout = defaultForceStopGrace
		} else {
			timeout = DefaultShutdownTimeout
		}
	}
	deadline := c.clock().Now().Add(timeout)
	if pathExists(c.Paths.VFKitSocketPath()) || c.HTTPClient != nil {
		stopCtx, cancel := context.WithTimeout(ctx, acpiStopSubTimeout(timeout))
		err := RequestACPIStop(stopCtx, c.Paths.VFKitSocketPath(), c.HTTPClient)
		cancel()
		if err != nil && !opts.Force && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, unix.ECONNREFUSED) {
			return fmt.Errorf("graceful stop during destroy failed: %w", err)
		}
		if err != nil && opts.Force {
			log.Warn("ACPI stop failed under --force; proceeding to host-only termination", "err", err)
		}
	}
	disks := c.discoverDiskPaths()
	err := c.waitForDiskReleaseUntil(ctx, disks, deadline, opts.PollInterval, timeout)
	if err == nil {
		return nil
	}
	if !opts.Force {
		return err
	}
	if c.KillVFKit == nil {
		return fmt.Errorf("force destroy cannot kill lingering vfkit: %w", err)
	}
	if killErr := c.KillVFKit(ctx); killErr != nil {
		return fmt.Errorf("force kill vfkit: %w", killErr)
	}
	return c.waitForDiskRelease(ctx, disks, timeout, opts.PollInterval)
}

func (c *Controller) retireVMArtifacts(quarantineDir string) error {
	retireList := c.discoverRetireTargets()
	if quarantineDir != "" && len(retireList) > 0 {
		if err := c.quarantineDisks(retireList, quarantineDir); err != nil {
			return err
		}
	} else {
		for _, src := range retireList {
			if err := os.Remove(src); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove %q: %w", src, err)
			}
		}
	}
	for _, logPath := range []string{c.Paths.ConsoleLogPath(), c.Paths.VFKitErrLogPath(), c.Paths.PhaseAFailedLogPath()} {
		if err := os.Remove(logPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove log %q: %w", logPath, err)
		}
	}
	if err := CleanupPhaseADir(c.Paths); err != nil {
		return err
	}
	if err := RemoveStaleSocket(c.Paths.VFKitSocketPath()); err != nil && !errors.Is(err, ErrSocketNotUnix) {
		return err
	}
	return nil
}

func (c *Controller) quarantineDisks(targets []string, quarantineDir string) error {
	if err := c.requireSameFS(c.Paths.VMDir(), quarantineDir); err != nil {
		return err
	}
	parentFD, vmDirFD, err := c.openAnchoredQuarantineParents(quarantineDir)
	if err != nil {
		return err
	}
	defer func() {
		_ = unix.Close(vmDirFD)
		_ = unix.Close(parentFD)
	}()
	subName := fmt.Sprintf("quarantine-%d", c.clock().Now().UnixNano())
	runDirFD, err := c.createQuarantineRunDir(parentFD, quarantineDir, subName)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(runDirFD) }()
	for _, src := range targets {
		name := filepath.Base(src)
		dstPath := filepath.Join(quarantineDir, subName, name)
		if err := c.moveAndLockQuarantineFile(vmDirFD, runDirFD, name, dstPath); err != nil {
			return err
		}
	}
	if err := unix.Fsync(runDirFD); err != nil {
		return fmt.Errorf("fsync quarantine run dir: %w", err)
	}
	if err := unix.Fsync(parentFD); err != nil {
		return fmt.Errorf("fsync quarantine parent dir: %w", err)
	}
	return nil
}

func (c *Controller) openAnchoredQuarantineParents(quarantineDir string) (parentFD, vmDirFD int, err error) {
	parentFD, err = unix.Open(quarantineDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, -1, fmt.Errorf("open quarantine dir %q: %w", quarantineDir, err)
	}
	var parentSt, vmSt unix.Stat_t
	if err = unix.Fstat(parentFD, &parentSt); err != nil {
		_ = unix.Close(parentFD)
		return -1, -1, fmt.Errorf("fstat quarantine dir %q: %w", quarantineDir, err)
	}
	if parentSt.Mode&0o022 != 0 || (getEUIDFunc() == 0 && parentSt.Uid != 0) {
		_ = unix.Close(parentFD)
		return -1, -1, fmt.Errorf("quarantine directory %q failed custody check", quarantineDir)
	}
	vmDirFD, err = unix.Open(c.Paths.VMDir(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(parentFD)
		return -1, -1, fmt.Errorf("open VM dir %q: %w", c.Paths.VMDir(), err)
	}
	if err = unix.Fstat(vmDirFD, &vmSt); err != nil {
		_ = unix.Close(vmDirFD)
		_ = unix.Close(parentFD)
		return -1, -1, fmt.Errorf("fstat VM dir %q: %w", c.Paths.VMDir(), err)
	}
	if vmSt.Dev != parentSt.Dev {
		_ = unix.Close(vmDirFD)
		_ = unix.Close(parentFD)
		return -1, -1, fmt.Errorf("%w (%w): %q and %q are on different filesystems",
			ErrCrossDeviceQuarantine, unix.EXDEV, c.Paths.VMDir(), quarantineDir)
	}
	return parentFD, vmDirFD, nil
}

func (c *Controller) createQuarantineRunDir(parentFD int, quarantineDir, subName string) (int, error) {
	if err := unix.Mkdirat(parentFD, subName, 0o700); err != nil {
		return -1, fmt.Errorf("mkdirat quarantine subdir %q: %w", subName, err)
	}
	runDirFD, err := unix.Openat(parentFD, subName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("openat quarantine subdir %q: %w", subName, err)
	}
	if err := unix.Fchmod(runDirFD, 0o700); err != nil {
		_ = unix.Close(runDirFD)
		return -1, fmt.Errorf("fchmod quarantine subdir %q: %w", subName, err)
	}
	if err := c.fchownFD(runDirFD, filepath.Join(quarantineDir, subName), 0, 0); err != nil {
		_ = unix.Close(runDirFD)
		return -1, fmt.Errorf("fchown quarantine subdir %q: %w", subName, err)
	}
	return runDirFD, nil
}

func (c *Controller) moveAndLockQuarantineFile(vmDirFD, runDirFD int, name, dstPath string) error {
	if err := unix.Renameat(vmDirFD, name, runDirFD, name); err != nil {
		return fmt.Errorf("renameat %q into quarantine: %w", name, err)
	}
	fileFD, err := unix.Openat(runDirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("openat quarantined %q: %w", name, err)
	}
	defer func() { _ = unix.Close(fileFD) }()
	if err := unix.Fchmod(fileFD, 0o600); err != nil {
		return fmt.Errorf("fchmod quarantined %q: %w", name, err)
	}
	if err := c.fchownFD(fileFD, dstPath, 0, 0); err != nil {
		return fmt.Errorf("fchown quarantined %q: %w", name, err)
	}
	return nil
}

func (c *Controller) fchownFD(fd int, path string, uid, gid int) error {
	if c.Fchown != nil {
		return c.Fchown(fd, uid, gid)
	}
	if c.Chown != nil {
		return c.Chown(path, uid, gid)
	}
	return unix.Fchown(fd, uid, gid)
}

func (c *Controller) wipeStateArtifacts() error {
	wipePaths := []string{
		c.Paths.K8sAPICAPath(),
		c.Paths.IngressOpenPath(),
		c.Paths.GuestKnownHostsPath(),
		c.Paths.OperatorSSHKeyPath(),
		c.Paths.OperatorSSHPubKeyPath(),
		c.Paths.GuestHostKeyPath(),
		c.Paths.GuestHostPubKeyPath(),
		filepath.Join(c.Paths.StateDir, "wg-host.key"),
		filepath.Join(c.Paths.StateDir, "wg-host.pub"),
		filepath.Join(c.Paths.StateDir, "wg-guest.key"),
		filepath.Join(c.Paths.StateDir, "wg-guest.pub"),
	}
	for _, p := range wipePaths {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("wipe state artifact %q: %w", p, err)
		}
	}
	return nil
}

func (c *Controller) discoverRetireTargets() []string {
	targets := c.discoverDiskPaths()
	if pathExists(c.Paths.EFIVarsPath()) {
		targets = append(targets, c.Paths.EFIVarsPath())
	}
	return targets
}

func (c *Controller) discoverDiskPaths() []string {
	entries, err := os.ReadDir(c.Paths.VMDir())
	if err != nil {
		return nil
	}
	var disks []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".img") {
			disks = append(disks, filepath.Join(c.Paths.VMDir(), e.Name()))
		}
	}
	return disks
}

func (c *Controller) specDiskPaths(spec *config.ClusterSpec) []string {
	disks := make([]string, 0, 1+len(spec.Kubernetes.LocalVolumes))
	disks = append(disks, c.Paths.RootDiskPath())
	return append(disks, c.specVolumePaths(spec)...)
}

func (c *Controller) specVolumePaths(spec *config.ClusterSpec) []string {
	vols := make([]string, 0, len(spec.Kubernetes.LocalVolumes))
	for _, vol := range spec.Kubernetes.LocalVolumes {
		vols = append(vols, c.Paths.LocalVolumeDiskPath(vol.Name))
	}
	return vols
}

func (c *Controller) waitForDiskRelease(ctx context.Context, diskPaths []string, timeout, poll time.Duration) error {
	if timeout <= 0 {
		timeout = DefaultShutdownTimeout
	}
	return c.waitForDiskReleaseUntil(ctx, diskPaths, c.clock().Now().Add(timeout), poll, timeout)
}

func (c *Controller) waitForDiskReleaseUntil(
	ctx context.Context,
	diskPaths []string,
	deadline time.Time,
	poll, budget time.Duration,
) error {
	if c.HasOpenDiskFDs == nil || len(diskPaths) == 0 {
		return nil
	}
	if poll <= 0 {
		poll = defaultPollPeriod
	}
	clk := c.clock()
	for {
		open, err := c.HasOpenDiskFDs(ctx, diskPaths)
		if err != nil {
			return fmt.Errorf("check open disk file descriptors: %w", err)
		}
		if !open {
			return nil
		}
		if !clk.Now().Before(deadline) {
			return fmt.Errorf("timed out after %s waiting for VM disk handles to close", budget)
		}
		if err := clk.Sleep(ctx, poll); err != nil {
			return err
		}
	}
}

func (c *Controller) resolveHostIdentity(ctx context.Context, skipProvision bool, log *slog.Logger) (HostIdentity, error) {
	var svcUID, svcGID uint32
	var err error
	if skipProvision && c.LookupIdentity != nil {
		svcUID, svcGID, err = c.LookupIdentity(DefaultServiceUser, DefaultServiceGroup)
	} else {
		svcUID, svcGID, err = EnsureServiceUser(ctx, c.CmdRunner, c.LookupIdentity, log)
	}
	if err != nil {
		return HostIdentity{}, err
	}
	return HostIdentity{
		RootUID:    0,
		WheelGID:   0,
		ServiceUID: svcUID,
		ServiceGID: svcGID,
	}, nil
}

func (c *Controller) clock() Clock {
	if c.Clock != nil {
		return c.Clock
	}
	return RealClock{}
}
