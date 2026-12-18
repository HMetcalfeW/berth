// Package vm manages the single-NIC vfkit ARM64 Ubuntu guest lifecycle, host
// custody layout, sparse APFS disk images, NoCloud Phase A provisioning,
// LaunchDaemon plists, and the vm-exec supervisor.
package vm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// DefaultStateDir is the persistent host state directory (0710 root:_berth).
	DefaultStateDir = "/var/db/berth"
	// DefaultRootRunDir is the boot-volatile root-only runtime directory (0700 root:wheel).
	DefaultRootRunDir = "/var/run/berth-root"
	// DefaultVMRunDir is the boot-volatile hypervisor socket directory (0700 _berth:wheel).
	DefaultVMRunDir = "/var/run/berth-vm"
	// DefaultPhaseADir is the ephemeral Phase A staging directory (0700 _berth:wheel).
	DefaultPhaseADir = "/var/run/berth-phase-a"
	// DefaultLaunchDaemonsDir is the system LaunchDaemons plist directory.
	DefaultLaunchDaemonsDir = "/Library/LaunchDaemons"
	// DefaultBerthBinary is the root-owned berth CLI binary invoked by launchd.
	DefaultBerthBinary = "/usr/local/bin/berth"

	// DefaultServiceUser is the dedicated non-login macOS user that runs vfkit.
	DefaultServiceUser = "_berth"
	// DefaultServiceGroup is the dedicated macOS group for VM artifact traversal.
	DefaultServiceGroup = "_berth"
	// DefaultWheelGroup is the macOS administrative wheel group.
	DefaultWheelGroup = "wheel"

	// MinFreeSpaceGiB is the minimum required APFS headroom before provisioning.
	MinFreeSpaceGiB = 30
	// MinFreeSpaceBytes is the minimum required APFS headroom in bytes (30 GiB).
	MinFreeSpaceBytes = uint64(MinFreeSpaceGiB) << 30

	// ServiceLabelVM is the launchd label for the VM supervisor daemon.
	ServiceLabelVM = "io.berth.vm"
	// ServiceLabelPF is the launchd label for the host packet filter daemon.
	ServiceLabelPF = "io.berth.pf"
	// ServiceLabelWG is the launchd label for the host WireGuard daemon.
	ServiceLabelWG = "io.berth.wg"

	// DefaultPhaseATimeout is the host-side hard deadline for Phase A first-boot prep.
	DefaultPhaseATimeout = 15 * time.Minute
	// DefaultShutdownTimeout is the default bounded wait for graceful ACPI stop.
	DefaultShutdownTimeout = 80 * time.Second
	// DefaultPFReadyTimeout is the bounded wait for host PF readiness.
	DefaultPFReadyTimeout = 60 * time.Second

	dsclPath          = "/usr/bin/dscl"
	maxSystemID       = 499
	minSystemID       = 200
	defaultPollPeriod = 500 * time.Millisecond
)

var (
	// ErrVMInhibited indicates /var/db/berth/vm-inhibit blocks starting or provisioning the VM.
	ErrVMInhibited = errors.New("vm start inhibited by persistent vm-inhibit marker")
	// ErrQCOW2Unsupported indicates a disk image carries QCOW2 magic instead of raw bytes.
	ErrQCOW2Unsupported = errors.New("qcow2 disk image is not supported; raw image required")
	// ErrInsufficientFreeSpace indicates the target filesystem lacks required APFS headroom.
	ErrInsufficientFreeSpace = errors.New("insufficient free space on target volume")
	// ErrCrossDeviceQuarantine indicates --quarantine-dir resides on a different filesystem.
	ErrCrossDeviceQuarantine = errors.New("quarantine directory must reside on the same filesystem")
	// ErrSocketNotUnix indicates an existing vfkit socket path is not a Unix domain socket.
	ErrSocketNotUnix = errors.New("vfkit socket path is not a unix socket")
	// ErrSocketActive indicates a live vfkit listener is already bound to vfkit.sock.
	ErrSocketActive = errors.New("vfkit socket is currently active")
	// ErrPhaseANonceMissing indicates Phase A ended without printing the expected completion nonce.
	ErrPhaseANonceMissing = errors.New("phase A completion nonce missing from console log")
	// ErrPFNotReady indicates host PF failed to reach the required ready state before timeout.
	ErrPFNotReady = errors.New("host packet filter not ready")
)

// CmdRunner executes a host command and returns combined output.
type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecCmdRunner implements CmdRunner using os/exec.
type ExecCmdRunner struct{}

// Run executes name with args bound to ctx and returns combined stdout/stderr.
func (ExecCmdRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	//nolint:gosec // callers pass validated absolute binary paths and typed arguments
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.CombinedOutput()
}

// Clock abstracts wall-clock reads and cancellable waits for deterministic tests.
type Clock interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration) error
}

// RealClock implements Clock using the standard time package.
type RealClock struct{}

// Now returns the current system time.
func (RealClock) Now() time.Time { return time.Now() }

// Sleep waits for d or returns ctx.Err() if canceled early.
func (RealClock) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ChownFunc sets numeric ownership on a filesystem path.
type ChownFunc func(path string, uid, gid int) error

// StatfsFunc queries filesystem free-space statistics for a path.
type StatfsFunc func(path string, st *unix.Statfs_t) error

// StatFunc queries low-level inode/device metadata for a path.
type StatFunc func(path string, st *unix.Stat_t) error

// LookupIdentityFunc resolves a macOS user and group name to numeric UID and GID.
type LookupIdentityFunc func(userName, groupName string) (uid, gid uint32, err error)

// HostIdentity carries numeric ownership IDs used to apply directory and file custody.
type HostIdentity struct {
	RootUID    uint32
	WheelGID   uint32
	ServiceUID uint32
	ServiceGID uint32
}

// HostPaths holds all host-side filesystem roots managed by Berth.
type HostPaths struct {
	StateDir         string
	RootRunDir       string
	VMRunDir         string
	PhaseADir        string
	LaunchDaemonsDir string
	BerthBinary      string
}

// DefaultHostPaths returns the canonical production macOS host layout.
func DefaultHostPaths() HostPaths {
	return HostPaths{
		StateDir:         DefaultStateDir,
		RootRunDir:       DefaultRootRunDir,
		VMRunDir:         DefaultVMRunDir,
		PhaseADir:        DefaultPhaseADir,
		LaunchDaemonsDir: DefaultLaunchDaemonsDir,
		BerthBinary:      DefaultBerthBinary,
	}
}

// Validate checks that every configured host root is a clean absolute path without control bytes.
func (p HostPaths) Validate() error {
	fields := []struct {
		name  string
		value string
	}{
		{name: "StateDir", value: p.StateDir},
		{name: "RootRunDir", value: p.RootRunDir},
		{name: "VMRunDir", value: p.VMRunDir},
		{name: "PhaseADir", value: p.PhaseADir},
		{name: "LaunchDaemonsDir", value: p.LaunchDaemonsDir},
		{name: "BerthBinary", value: p.BerthBinary},
	}
	for _, f := range fields {
		if !isCleanAbsPath(f.value) {
			return fmt.Errorf("host path %s %q must be a clean absolute path", f.name, f.value)
		}
		if hasControlChars(f.value) {
			return fmt.Errorf("host path %s contains control characters", f.name)
		}
	}
	return nil
}

// VMDir returns the VM artifact directory (/var/db/berth/vm).
func (p HostPaths) VMDir() string { return filepath.Join(p.StateDir, "vm") }

// RootDiskPath returns the sparse raw root disk path.
func (p HostPaths) RootDiskPath() string { return filepath.Join(p.VMDir(), "root.img") }

// LocalVolumeDiskPath returns the sparse raw disk path for a named local volume.
func (p HostPaths) LocalVolumeDiskPath(name string) string {
	return filepath.Join(p.VMDir(), name+".img")
}

// EFIVarsPath returns the steady-state EFI variable store path.
func (p HostPaths) EFIVarsPath() string { return filepath.Join(p.VMDir(), "efi-vars.bin") }

// PhaseAEFIVarsPath returns the ephemeral Phase A EFI variable store path.
func (p HostPaths) PhaseAEFIVarsPath() string { return filepath.Join(p.PhaseADir, "efi-vars.bin") }

// PhaseASeedDir returns the ephemeral NoCloud seed input directory.
func (p HostPaths) PhaseASeedDir() string { return filepath.Join(p.PhaseADir, "seed") }

// PhaseASeedISOPath returns the ephemeral CIDATA ISO path.
func (p HostPaths) PhaseASeedISOPath() string { return filepath.Join(p.PhaseADir, "seed.iso") }

// PhaseAConsoleLogPath returns the ephemeral Phase A serial console log path.
func (p HostPaths) PhaseAConsoleLogPath() string { return filepath.Join(p.PhaseADir, "console.log") }

// PhaseAFailedLogPath returns the preserved console log copied on Phase A failure.
func (p HostPaths) PhaseAFailedLogPath() string {
	return filepath.Join(p.VMDir(), "phase-a-failed.log")
}

// ConsoleLogPath returns the steady-state VM serial console log path.
func (p HostPaths) ConsoleLogPath() string { return filepath.Join(p.VMDir(), "console.log") }

// VFKitErrLogPath returns the steady-state hypervisor stderr log path.
func (p HostPaths) VFKitErrLogPath() string { return filepath.Join(p.VMDir(), "vfkit.err.log") }

// VFKitSocketPath returns the vfkit REST Unix domain socket path.
func (p HostPaths) VFKitSocketPath() string { return filepath.Join(p.VMRunDir, "vfkit.sock") }

// ClusterSpecPath returns the persisted canonical ClusterSpec JSON path.
func (p HostPaths) ClusterSpecPath() string { return filepath.Join(p.StateDir, "cluster-spec.json") }

// VMInhibitPath returns the persistent vm-inhibit guard marker path.
func (p HostPaths) VMInhibitPath() string { return filepath.Join(p.StateDir, "vm-inhibit") }

// IngressOpenPath returns the persistent ingress-open marker path.
func (p HostPaths) IngressOpenPath() string { return filepath.Join(p.StateDir, "ingress.open") }

// K8sAPICAPath returns the persisted Kubernetes API server CA bundle path.
func (p HostPaths) K8sAPICAPath() string { return filepath.Join(p.StateDir, "k8s-api-ca.pem") }

// GuestKnownHostsPath returns the pinned guest SSH known_hosts file path.
func (p HostPaths) GuestKnownHostsPath() string {
	return filepath.Join(p.StateDir, "guest_known_hosts")
}

// OperatorSSHKeyPath returns the root-owned operator SSH private key path.
func (p HostPaths) OperatorSSHKeyPath() string {
	return filepath.Join(p.StateDir, "berth-op_ed25519")
}

// OperatorSSHPubKeyPath returns the operator SSH public key path.
func (p HostPaths) OperatorSSHPubKeyPath() string {
	return filepath.Join(p.StateDir, "berth-op_ed25519.pub")
}

// GuestHostKeyPath returns the pre-seeded guest SSH host private key path.
func (p HostPaths) GuestHostKeyPath() string {
	return filepath.Join(p.StateDir, "guest_host_ed25519")
}

// GuestHostPubKeyPath returns the pre-seeded guest SSH host public key path.
func (p HostPaths) GuestHostPubKeyPath() string {
	return filepath.Join(p.StateDir, "guest_host_ed25519.pub")
}

// StopRequestedPath returns the boot-volatile stop-requested marker path.
func (p HostPaths) StopRequestedPath() string {
	return filepath.Join(p.RootRunDir, "stop-requested")
}

// PlistPath returns the LaunchDaemon plist path for a given reverse-DNS label.
func (p HostPaths) PlistPath(label string) string {
	return filepath.Join(p.LaunchDaemonsDir, label+".plist")
}

// DefaultLookupIdentity resolves userName and groupName via the host account database.
func DefaultLookupIdentity(userName, groupName string) (uint32, uint32, error) {
	u, err := user.Lookup(userName)
	if err != nil {
		return 0, 0, fmt.Errorf("lookup user %q: %w", userName, err)
	}
	g, err := user.LookupGroup(groupName)
	if err != nil {
		return 0, 0, fmt.Errorf("lookup group %q: %w", groupName, err)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("parse uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("parse gid %q: %w", g.Gid, err)
	}
	return uint32(uid), uint32(gid), nil
}

// EnsureServiceUser deterministically provisions the macOS _berth system group
// and non-login user via dscl if absent, returning its numeric UID and GID.
func EnsureServiceUser(
	ctx context.Context,
	runner CmdRunner,
	lookup LookupIdentityFunc,
	logger *slog.Logger,
) (uint32, uint32, error) {
	log := defaultLogger(logger).With("func", "EnsureServiceUser")
	if lookup != nil {
		if uid, gid, err := lookup(DefaultServiceUser, DefaultServiceGroup); err == nil {
			log.Debug("service account already exists", "user", DefaultServiceUser, "uid", uid, "gid", gid)
			return uid, gid, nil
		}
	}
	if runner == nil {
		return 0, 0, errors.New("command runner is required to provision service user")
	}
	gid, err := ensureServiceGroup(ctx, runner, log)
	if err != nil {
		return 0, 0, err
	}
	uid, err := ensureServiceAccount(ctx, runner, gid, log)
	if err != nil {
		return 0, 0, err
	}
	return uid, gid, nil
}

func ensureServiceGroup(ctx context.Context, runner CmdRunner, log *slog.Logger) (uint32, error) {
	out, err := runner.Run(ctx, dsclPath, ".", "-read", "/Groups/"+DefaultServiceGroup, "PrimaryGroupID")
	if err == nil {
		return parseDSCLUint32(out, "PrimaryGroupID")
	}
	listOut, listErr := runner.Run(ctx, dsclPath, ".", "-list", "/Groups", "PrimaryGroupID")
	if listErr != nil {
		return 0, fmt.Errorf("list macOS group IDs: %w: %s", listErr, strings.TrimSpace(string(listOut)))
	}
	gid, err := pickFreeSystemID(parseDSCLIDSet(listOut), maxSystemID)
	if err != nil {
		return 0, fmt.Errorf("allocate group id for %s: %w", DefaultServiceGroup, err)
	}
	cmds := [][]string{
		{".", "-create", "/Groups/" + DefaultServiceGroup},
		{".", "-create", "/Groups/" + DefaultServiceGroup, "PrimaryGroupID", strconv.FormatUint(uint64(gid), 10)},
		{".", "-create", "/Groups/" + DefaultServiceGroup, "RealName", "Berth VM Service Group"},
	}
	for _, args := range cmds {
		if cmdOut, runErr := runner.Run(ctx, dsclPath, args...); runErr != nil {
			return 0, fmt.Errorf("dscl %v: %w: %s", args, runErr, strings.TrimSpace(string(cmdOut)))
		}
	}
	log.Info("created system group", "group", DefaultServiceGroup, "gid", gid)
	return gid, nil
}

func ensureServiceAccount(ctx context.Context, runner CmdRunner, gid uint32, log *slog.Logger) (uint32, error) {
	out, err := runner.Run(ctx, dsclPath, ".", "-read", "/Users/"+DefaultServiceUser, "UniqueID")
	if err == nil {
		return parseDSCLUint32(out, "UniqueID")
	}
	listOut, listErr := runner.Run(ctx, dsclPath, ".", "-list", "/Users", "UniqueID")
	if listErr != nil {
		return 0, fmt.Errorf("list macOS user IDs: %w: %s", listErr, strings.TrimSpace(string(listOut)))
	}
	uid, err := pickFreeSystemID(parseDSCLIDSet(listOut), gid)
	if err != nil {
		return 0, fmt.Errorf("allocate user id for %s: %w", DefaultServiceUser, err)
	}
	cmds := [][]string{
		{".", "-create", "/Users/" + DefaultServiceUser},
		{".", "-create", "/Users/" + DefaultServiceUser, "UniqueID", strconv.FormatUint(uint64(uid), 10)},
		{".", "-create", "/Users/" + DefaultServiceUser, "PrimaryGroupID", strconv.FormatUint(uint64(gid), 10)},
		{".", "-create", "/Users/" + DefaultServiceUser, "UserShell", "/usr/bin/false"},
		{".", "-create", "/Users/" + DefaultServiceUser, "NFSHomeDirectory", "/var/empty"},
		{".", "-create", "/Users/" + DefaultServiceUser, "RealName", "Berth VM Service User"},
		{".", "-create", "/Users/" + DefaultServiceUser, "Password", "*"},
	}
	for _, args := range cmds {
		if cmdOut, runErr := runner.Run(ctx, dsclPath, args...); runErr != nil {
			return 0, fmt.Errorf("dscl %v: %w: %s", args, runErr, strings.TrimSpace(string(cmdOut)))
		}
	}
	log.Info("created non-login service user", "user", DefaultServiceUser, "uid", uid, "gid", gid)
	return uid, nil
}

func parseDSCLUint32(out []byte, key string) (uint32, error) {
	for line := range strings.SplitSeq(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.TrimSuffix(fields[0], ":") == key {
			v, err := strconv.ParseUint(fields[1], 10, 32)
			if err != nil {
				return 0, fmt.Errorf("parse %s %q: %w", key, fields[1], err)
			}
			return uint32(v), nil
		}
	}
	return 0, fmt.Errorf("dscl output missing %s", key)
}

func parseDSCLIDSet(out []byte) map[uint32]struct{} {
	used := make(map[uint32]struct{})
	for line := range strings.SplitSeq(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if v, err := strconv.ParseUint(fields[len(fields)-1], 10, 32); err == nil {
			used[uint32(v)] = struct{}{}
		}
	}
	return used
}

func pickFreeSystemID(used map[uint32]struct{}, start uint32) (uint32, error) {
	if start > maxSystemID {
		start = maxSystemID
	}
	for candidate := start; candidate >= minSystemID; candidate-- {
		if _, taken := used[candidate]; !taken {
			return candidate, nil
		}
	}
	for candidate := uint32(maxSystemID); candidate > start; candidate-- {
		if _, taken := used[candidate]; !taken {
			return candidate, nil
		}
	}
	return 0, fmt.Errorf("no free system ID between %d and %d", minSystemID, maxSystemID)
}

// EnsureHostDirs creates the persistent and runtime host directories with exact
// custody permissions and ownership, rejecting symlinked directories.
func EnsureHostDirs(paths HostPaths, ids HostIdentity, chown ChownFunc, logger *slog.Logger) error {
	log := defaultLogger(logger).With("func", "EnsureHostDirs")
	if err := paths.Validate(); err != nil {
		return err
	}
	specs := []dirCustody{
		// 0710 root:_berth allows _berth traversal to vm/ without listing /var/db/berth secrets.
		{path: paths.StateDir, perm: 0o710, uid: ids.RootUID, gid: ids.ServiceGID},
		{path: paths.VMDir(), perm: 0o750, uid: ids.RootUID, gid: ids.ServiceGID},
		{path: paths.RootRunDir, perm: 0o700, uid: ids.RootUID, gid: ids.WheelGID},
		{path: paths.VMRunDir, perm: 0o700, uid: ids.ServiceUID, gid: ids.WheelGID},
	}
	for _, spec := range specs {
		if err := ensureOwnedDir(spec, chown); err != nil {
			return err
		}
		log.Debug("verified host directory custody", "path", spec.path, "perm", fmt.Sprintf("%04o", spec.perm))
	}
	return nil
}

// PreparePhaseADir recreates the ephemeral Phase A staging directory (0700 _berth:wheel)
// and its seed input subdirectory cleanly.
func PreparePhaseADir(paths HostPaths, ids HostIdentity, chown ChownFunc) error {
	if err := paths.Validate(); err != nil {
		return err
	}
	if err := CleanupPhaseADir(paths); err != nil {
		return err
	}
	dirs := []dirCustody{
		{path: paths.PhaseADir, perm: 0o700, uid: ids.ServiceUID, gid: ids.WheelGID},
		{path: paths.PhaseASeedDir(), perm: 0o700, uid: ids.ServiceUID, gid: ids.WheelGID},
	}
	for _, d := range dirs {
		if err := ensureOwnedDir(d, chown); err != nil {
			return err
		}
	}
	return nil
}

// CleanupPhaseADir deletes the ephemeral Phase A staging directory after verifying
// its basename is strictly "berth-phase-a".
func CleanupPhaseADir(paths HostPaths) error {
	clean := filepath.Clean(paths.PhaseADir)
	if !isCleanAbsPath(paths.PhaseADir) || clean == "/" || filepath.Base(clean) != "berth-phase-a" {
		return fmt.Errorf("refusing to clean unsafe PhaseADir %q", paths.PhaseADir)
	}
	if err := os.RemoveAll(clean); err != nil {
		return fmt.Errorf("remove phase A dir %q: %w", clean, err)
	}
	return nil
}

type dirCustody struct {
	path string
	perm os.FileMode
	uid  uint32
	gid  uint32
}

func ensureOwnedDir(spec dirCustody, chown ChownFunc) error {
	info, err := os.Lstat(spec.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if mkErr := os.MkdirAll(spec.path, spec.perm); mkErr != nil {
			return fmt.Errorf("create directory %q: %w", spec.path, mkErr)
		}
	case err != nil:
		return fmt.Errorf("lstat directory %q: %w", spec.path, err)
	default:
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("path %q must be a real directory", spec.path)
		}
	}
	if err := os.Chmod(spec.path, spec.perm); err != nil {
		return fmt.Errorf("chmod directory %q: %w", spec.path, err)
	}
	if chown != nil {
		uid, gid, convErr := idPairToInts(spec.uid, spec.gid)
		if convErr != nil {
			return convErr
		}
		if err := chown(spec.path, uid, gid); err != nil {
			return fmt.Errorf("chown directory %q: %w", spec.path, err)
		}
	}
	return nil
}

// CheckFreeSpace verifies the filesystem backing path has at least minBytes available.
// If path does not exist yet, it checks the nearest existing ancestor directory.
func CheckFreeSpace(path string, minBytes uint64, statfs StatfsFunc) (uint64, error) {
	if !isCleanAbsPath(path) {
		return 0, fmt.Errorf("free space check path %q must be a clean absolute path", path)
	}
	if statfs == nil {
		statfs = unix.Statfs
	}
	target, err := nearestExistingPath(path)
	if err != nil {
		return 0, fmt.Errorf("resolve free space target for %q: %w", path, err)
	}
	var st unix.Statfs_t
	if err := statfs(target, &st); err != nil {
		return 0, fmt.Errorf("statfs %q: %w", target, err)
	}
	bsize := uint64(st.Bsize)
	if bsize == 0 {
		return 0, fmt.Errorf("statfs %q returned zero block size", target)
	}
	var avail uint64
	if st.Bavail > math.MaxUint64/bsize {
		avail = math.MaxUint64
	} else {
		avail = st.Bavail * bsize
	}
	if avail < minBytes {
		return avail, fmt.Errorf("%w: %q has %d GiB available, require at least %d GiB",
			ErrInsufficientFreeSpace, target, avail>>30, minBytes>>30)
	}
	return avail, nil
}

func nearestExistingPath(path string) (string, error) {
	cur := filepath.Clean(path)
	for {
		_, err := os.Stat(cur)
		if err == nil {
			return cur, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		cur = parent
	}
}

func idPairToInts(uid, gid uint32) (int, int, error) {
	if uint64(uid) > uint64(math.MaxInt) || uint64(gid) > uint64(math.MaxInt) {
		return 0, 0, fmt.Errorf("numeric ownership out of range: uid=%d gid=%d", uid, gid)
	}
	return int(uid), int(gid), nil
}

func isCleanAbsPath(p string) bool {
	return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p
}

func hasControlChars(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func defaultLogger(logger *slog.Logger) *slog.Logger {
	if logger != nil {
		return logger
	}
	return slog.Default()
}
