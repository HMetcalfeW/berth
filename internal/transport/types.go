// Package transport implements host-to-guest networking, Darwin pf anchoring,
// host wireguard-go supervision, guest nftables/systemd/helper artifact
// generation, and operator ingress/maintenance/image controllers for berth.
package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// WireGuardPort is the UDP listen port for the guest WireGuard tunnel.
	WireGuardPort = 51820
	// SSHPort is the TCP port for guest operator SSH over the WireGuard tunnel.
	SSHPort = 22

	// BridgeInterface is the macOS vmnet bridge interface shared with vfkit.
	BridgeInterface = "bridge100"
	// ExternalInterface is the default macOS host LAN interface.
	ExternalInterface = "en0"
	// PFAnchorName is the Darwin pf anchor managed by berth.
	PFAnchorName = "io.berth"

	// GuestSSHUser is the restricted non-root guest operator user.
	GuestSSHUser = "berth-op"

	// MinMaintTTLSeconds is the shortest permitted maintenance window duration.
	MinMaintTTLSeconds = 1
	// MaxMaintTTLSeconds is the hard upper bound for a maintenance window (30m).
	MaxMaintTTLSeconds = 1800
	// MaintModePull opens root-only DNS and TCP 443 egress for image pulls.
	MaintModePull = "pull"
	// MaintModeApt opens root and _apt DNS plus TCP 80/443 for OS patching.
	MaintModeApt = "apt"

	// DefaultCiliumMarkMask is the default Cilium proxy packet mark bitmask.
	DefaultCiliumMarkMask = "0xf00"
	// DefaultCiliumToProxyMark is the default Cilium to-proxy packet mark.
	DefaultCiliumToProxyMark = "0x200"
	// DefaultCiliumFromProxyMark is the default Cilium from-proxy packet mark.
	DefaultCiliumFromProxyMark = "0xb00"

	// DefaultHostBerthBin is the root-owned berth CLI path referenced by sudoers.
	DefaultHostBerthBin = "/usr/local/bin/berth"
	// DefaultPFctlBin is the Darwin pfctl binary path.
	DefaultPFctlBin = "/sbin/pfctl"
	// DefaultIfconfigBin is the Darwin ifconfig binary path.
	DefaultIfconfigBin = "/sbin/ifconfig"
	// DefaultRouteBin is the Darwin route binary path.
	DefaultRouteBin = "/sbin/route"
	// DefaultSysctlBin is the Darwin sysctl binary path.
	DefaultSysctlBin = "/usr/sbin/sysctl"
	// DefaultSSHBin is the macOS OpenSSH client binary path.
	DefaultSSHBin = "/usr/bin/ssh"
	// DefaultWGBin is the wireguard-tools wg binary path.
	DefaultWGBin = "/usr/local/bin/wg"
	// DefaultWireGuardGoBin is the wireguard-go userspace daemon path.
	DefaultWireGuardGoBin = "/usr/local/bin/wireguard-go"

	// DefaultMaxSSHOutputBytes caps stdout/stderr from a single guest SSH command.
	DefaultMaxSSHOutputBytes = 64 * 1024

	defaultTestPeerOffset = 200
	maxSmallFileBytes     = 1 << 20
)

var (
	errOutputLimitExceeded = errors.New("command output exceeded maximum buffer limit")
	safeSSHArgPattern      = regexp.MustCompile(`^[A-Za-z0-9_./:@+=,-]+$`)
	utunNamePattern        = regexp.MustCompile(`^utun[0-9]+$`)
	hexMarkPattern         = regexp.MustCompile(`^0x[0-9a-fA-F]+$`)
	sudoUserPattern        = regexp.MustCompile(`^%?[a-zA-Z0-9._-]+$`)
	safeHostBinPattern     = regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`)
)

// GuestArtifact represents one deterministically generated file for the guest VM
// or host configuration surface.
type GuestArtifact struct {
	Path    string
	Mode    os.FileMode
	Content string
}

// Paths centralizes all host-side filesystem and binary paths used by transport
// supervisors and operator controllers so tests can isolate state in temp dirs.
type Paths struct {
	StateDir         string
	RunDir           string
	ClusterSpec      string
	IngressOpen      string
	K8sAPICA         string
	HostSSHKey       string
	GuestKnownHosts  string
	HostWGPrivateKey string
	HostWGPublicKey  string
	GuestWGPublicKey string
	PFConf           string
	PFAnchor         string
	DHCPDLeases      string
	WGUtunRaw        string
	WGUtun           string
	HostSudoers      string
	ExternalIface    string
	PFctlBin         string
	IfconfigBin      string
	RouteBin         string
	SysctlBin        string
	SSHBin           string
	WGBin            string
	WireGuardGoBin   string
	HostBerthBin     string
}

// DefaultPaths returns the production macOS host paths for berth.
func DefaultPaths() Paths {
	return Paths{
		StateDir:         "/var/db/berth",
		RunDir:           "/var/run/berth-root",
		ClusterSpec:      "/var/db/berth/cluster-spec.json",
		IngressOpen:      "/var/db/berth/ingress.open",
		K8sAPICA:         "/var/db/berth/k8s-api-ca.pem",
		HostSSHKey:       "/var/db/berth/berth-op_ed25519",
		GuestKnownHosts:  "/var/db/berth/guest_known_hosts",
		HostWGPrivateKey: "/var/db/berth/wg-host.key",
		HostWGPublicKey:  "/var/db/berth/wg-host.pub",
		GuestWGPublicKey: "/var/db/berth/wg-guest.pub",
		PFConf:           "/etc/pf.berth.conf",
		PFAnchor:         "/etc/pf.anchors/io.berth",
		DHCPDLeases:      "/var/db/dhcpd_leases",
		WGUtunRaw:        "/var/run/berth-root/wg.utun.raw",
		WGUtun:           "/var/run/berth-root/wg.utun",
		HostSudoers:      "/etc/sudoers.d/berth-operator",
		ExternalIface:    ExternalInterface,
		PFctlBin:         DefaultPFctlBin,
		IfconfigBin:      DefaultIfconfigBin,
		RouteBin:         DefaultRouteBin,
		SysctlBin:        DefaultSysctlBin,
		SSHBin:           DefaultSSHBin,
		WGBin:            DefaultWGBin,
		WireGuardGoBin:   DefaultWireGuardGoBin,
		HostBerthBin:     DefaultHostBerthBin,
	}
}

func (p Paths) withDefaults() Paths {
	d := DefaultPaths()
	fillString(&p.StateDir, d.StateDir)
	fillString(&p.RunDir, d.RunDir)
	fillString(&p.ClusterSpec, d.ClusterSpec)
	fillString(&p.IngressOpen, d.IngressOpen)
	fillString(&p.K8sAPICA, d.K8sAPICA)
	fillString(&p.HostSSHKey, d.HostSSHKey)
	fillString(&p.GuestKnownHosts, d.GuestKnownHosts)
	fillString(&p.HostWGPrivateKey, d.HostWGPrivateKey)
	fillString(&p.HostWGPublicKey, d.HostWGPublicKey)
	fillString(&p.GuestWGPublicKey, d.GuestWGPublicKey)
	fillString(&p.PFConf, d.PFConf)
	fillString(&p.PFAnchor, d.PFAnchor)
	fillString(&p.DHCPDLeases, d.DHCPDLeases)
	fillString(&p.WGUtunRaw, d.WGUtunRaw)
	fillString(&p.WGUtun, d.WGUtun)
	fillString(&p.HostSudoers, d.HostSudoers)
	fillString(&p.ExternalIface, d.ExternalIface)
	fillString(&p.PFctlBin, d.PFctlBin)
	fillString(&p.IfconfigBin, d.IfconfigBin)
	fillString(&p.RouteBin, d.RouteBin)
	fillString(&p.SysctlBin, d.SysctlBin)
	fillString(&p.SSHBin, d.SSHBin)
	fillString(&p.WGBin, d.WGBin)
	fillString(&p.WireGuardGoBin, d.WireGuardGoBin)
	fillString(&p.HostBerthBin, d.HostBerthBin)
	return p
}

func fillString(dst *string, fallback string) {
	if *dst == "" {
		*dst = fallback
	}
}

// CmdSpec describes a single external process invocation.
type CmdSpec struct {
	Name           string
	Args           []string
	Env            []string
	Stdin          io.Reader
	MaxOutputBytes int
}

// CmdResult captures standard output and standard error from a completed command.
type CmdResult struct {
	Stdout []byte
	Stderr []byte
}

// CmdRunner abstracts short-lived external command execution for deterministic testing.
type CmdRunner interface {
	Run(ctx context.Context, spec CmdSpec) (CmdResult, error)
}

// Process represents a running supervised child process such as wireguard-go.
type Process interface {
	Wait() error
	Signal(sig os.Signal) error
	Kill() error
}

// ProcessStarter launches long-running supervised child processes.
type ProcessStarter interface {
	Start(ctx context.Context, spec CmdSpec) (Process, error)
}

// OSCmdRunner executes commands and supervised processes via os/exec.
type OSCmdRunner struct{}

// Run executes spec synchronously until completion or context cancellation.
func (OSCmdRunner) Run(ctx context.Context, spec CmdSpec) (CmdResult, error) {
	if spec.Name == "" {
		return CmdResult{}, errors.New("command name must not be empty")
	}
	//nolint:gosec // Command binaries and arguments are validated by transport callers from root-owned config.
	cmd := exec.CommandContext(ctx, spec.Name, spec.Args...)
	if len(spec.Env) > 0 {
		cmd.Env = spec.Env
	}
	if spec.Stdin != nil {
		cmd.Stdin = spec.Stdin
	}
	stdout := &limitedBuffer{limit: spec.MaxOutputBytes}
	stderr := &limitedBuffer{limit: spec.MaxOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	res := CmdResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if stdout.overflow {
		return res, fmt.Errorf("run %s stdout: %w (%d bytes)", spec.Name, errOutputLimitExceeded, spec.MaxOutputBytes)
	}
	if stderr.overflow {
		return res, fmt.Errorf("run %s stderr: %w (%d bytes)", spec.Name, errOutputLimitExceeded, spec.MaxOutputBytes)
	}
	if err != nil {
		return res, fmt.Errorf("run %s: %w (stderr: %s)", spec.Name, err, strings.TrimSpace(string(res.Stderr)))
	}
	return res, nil
}

// Start launches spec in the foreground without binding it to exec.CommandContext
// so supervisors can deliver SIGTERM with a grace period instead of immediate SIGKILL.
func (OSCmdRunner) Start(ctx context.Context, spec CmdSpec) (Process, error) {
	if spec.Name == "" {
		return nil, errors.New("command name must not be empty")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start %s: %w", spec.Name, err)
	}
	//nolint:noctx,gosec // Supervised child shutdown uses explicit SIGTERM grace period via stopProcess; binary/args are config-pinned.
	cmd := exec.Command(spec.Name, spec.Args...)
	if len(spec.Env) > 0 {
		cmd.Env = spec.Env
	}
	if spec.Stdin != nil {
		cmd.Stdin = spec.Stdin
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", spec.Name, err)
	}
	return &osProcess{cmd: cmd}, nil
}

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.limit > 0 && l.buf.Len()+len(p) > l.limit {
		l.overflow = true
		return 0, errOutputLimitExceeded
	}
	return l.buf.Write(p)
}

func (l *limitedBuffer) Bytes() []byte {
	return l.buf.Bytes()
}

type osProcess struct {
	cmd *exec.Cmd
}

func (p *osProcess) Wait() error {
	return p.cmd.Wait()
}

func (p *osProcess) Signal(sig os.Signal) error {
	if p.cmd.Process == nil {
		return errors.New("process not started")
	}
	return p.cmd.Process.Signal(sig)
}

func (p *osProcess) Kill() error {
	if p.cmd.Process == nil {
		return errors.New("process not started")
	}
	return p.cmd.Process.Kill()
}

// SSHClient invokes fixed remote commands on the guest over hardened OpenSSH.
type SSHClient struct {
	SSHBin         string
	Host           netip.Addr
	Port           int
	User           string
	IdentityFile   string
	KnownHostsFile string
	ConnectTimeout time.Duration
	MaxOutputBytes int
	Runner         CmdRunner
}

// NewSSHClient builds a hardened SSHClient pinned to guestHost:22 and guest_known_hosts.
func NewSSHClient(paths Paths, guestHost netip.Addr, runner CmdRunner) (*SSHClient, error) {
	p := paths.withDefaults()
	if !guestHost.IsValid() || !guestHost.Is4() {
		return nil, fmt.Errorf("guest SSH host %q must be a valid IPv4 address", guestHost)
	}
	if runner == nil {
		runner = OSCmdRunner{}
	}
	if !isCleanAbsPath(p.HostSSHKey) {
		return nil, fmt.Errorf("host SSH key path %q must be a clean absolute path", p.HostSSHKey)
	}
	if !isCleanAbsPath(p.GuestKnownHosts) {
		return nil, fmt.Errorf("guest known_hosts path %q must be a clean absolute path", p.GuestKnownHosts)
	}
	return &SSHClient{
		SSHBin:         p.SSHBin,
		Host:           guestHost,
		Port:           SSHPort,
		User:           GuestSSHUser,
		IdentityFile:   p.HostSSHKey,
		KnownHostsFile: p.GuestKnownHosts,
		ConnectTimeout: 10 * time.Second,
		MaxOutputBytes: DefaultMaxSSHOutputBytes,
		Runner:         runner,
	}, nil
}

// Run executes remoteArgs on the guest via hardened /usr/bin/ssh with strict
// argument validation and bounded output buffering.
func (c *SSHClient) Run(ctx context.Context, stdin io.Reader, remoteArgs ...string) (CmdResult, error) {
	args, err := c.buildArgs(remoteArgs)
	if err != nil {
		return CmdResult{}, err
	}
	sshBin := c.SSHBin
	if sshBin == "" {
		sshBin = DefaultSSHBin
	}
	runner := c.Runner
	if runner == nil {
		runner = OSCmdRunner{}
	}
	if stdin == nil {
		stdin = bytes.NewReader(nil)
	}
	maxOut := c.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = DefaultMaxSSHOutputBytes
	}
	res, err := runner.Run(ctx, CmdSpec{
		Name:           sshBin,
		Args:           args,
		Stdin:          stdin,
		MaxOutputBytes: maxOut,
	})
	if len(res.Stdout) > maxOut {
		return CmdResult{}, fmt.Errorf("guest SSH stdout exceeded %d-byte cap: %w", maxOut, errOutputLimitExceeded)
	}
	if len(res.Stderr) > maxOut {
		return CmdResult{}, fmt.Errorf("guest SSH stderr exceeded %d-byte cap: %w", maxOut, errOutputLimitExceeded)
	}
	return res, err
}

func (c *SSHClient) buildArgs(remoteArgs []string) ([]string, error) {
	if len(remoteArgs) == 0 {
		return nil, errors.New("remote SSH command must not be empty")
	}
	for i, arg := range remoteArgs {
		if !safeSSHArgPattern.MatchString(arg) {
			return nil, fmt.Errorf("remote SSH argument %d (%q) contains disallowed characters", i, arg)
		}
	}
	port := c.Port
	if port == 0 {
		port = SSHPort
	}
	user := c.User
	if user == "" {
		user = GuestSSHUser
	}
	timeoutSec := int(c.ConnectTimeout.Seconds())
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	args := []string{
		"-F", "/dev/null",
		"-o", "BatchMode=yes",
		"-o", "ClearAllForwardings=yes",
		"-o", "ProxyCommand=none",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "UserKnownHostsFile=" + c.KnownHostsFile,
		"-o", "IdentitiesOnly=yes",
		"-o", "ControlPath=none",
		"-o", "UpdateHostKeys=no",
		"-o", "HostKeyAlgorithms=ssh-ed25519",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=3",
		"-o", "ConnectTimeout=" + strconv.Itoa(timeoutSec),
		"-p", strconv.Itoa(port),
		"-i", c.IdentityFile,
		user + "@" + c.Host.String(),
		"--",
	}
	return append(args, remoteArgs...), nil
}

func defaultLogger(logger *slog.Logger) *slog.Logger {
	if logger != nil {
		return logger
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func isCleanAbsPath(p string) bool {
	return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, " \t\r\n")
}

// readRegularFile opens path without following symlinks, verifies it is a regular
// file, and reads at most maxBytes.
func readRegularFile(path string, maxBytes int64) ([]byte, error) {
	return readRegularChecked(path, maxBytes, false, false)
}

// readCustodyFile opens a berth custody file without following symlinks, verifies
// mode restrictions (no group/other write; <=0600 when privateOnly) and root UID
// ownership when running as euid 0, and reads at most maxBytes.
func readCustodyFile(path string, maxBytes int64, privateOnly bool) ([]byte, error) {
	return readRegularChecked(path, maxBytes, true, privateOnly)
}

func readRegularChecked(path string, maxBytes int64, checkCustody, privateOnly bool) ([]byte, error) {
	if path == "" {
		return nil, errors.New("file path must not be empty")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	if fd < 0 {
		return nil, fmt.Errorf("open %q: invalid file descriptor", path)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	if checkCustody {
		if err := verifyCustodyInfo(path, info, privateOnly); err != nil {
			return nil, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%q exceeds maximum size of %d bytes", path, maxBytes)
	}
	return data, nil
}

func verifyCustodyInfo(path string, info os.FileInfo, privateOnly bool) error {
	perm := info.Mode().Perm()
	if privateOnly && perm&0o077 != 0 {
		return fmt.Errorf("custody file %q mode %04o must not grant group/other access", path, perm)
	}
	if perm&0o022 != 0 {
		return fmt.Errorf("custody file %q mode %04o must not be group/world writable", path, perm)
	}
	if os.Geteuid() == 0 {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return fmt.Errorf("custody file %q must be owned by root (uid 0)", path)
		}
	}
	return nil
}

// writeFileAtomic stages data into a sibling temporary file, fsyncs it, sets
// mode, and atomically renames it over dst.
func writeFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create parent directory %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".berth-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file %q: %w", tmpPath, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file %q: %w", tmpPath, err)
	}
	if os.Geteuid() == 0 {
		// Prevent BSD VFS directory GID inheritance (e.g. _berth on /var/db/berth)
		// from leaking root-custody files out of root:wheel (0:0).
		if err := tmp.Chown(0, 0); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("chown temp file %q to root:wheel: %w", tmpPath, err)
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file %q: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("rename %q to %q: %w", tmpPath, dst, err)
	}
	cleanup = false
	return nil
}

func fileExists(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}
