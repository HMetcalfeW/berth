package verify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/transport"
	"berth.io/berth/internal/vm"
)

const (
	// SuiteAll selects every WP1.1 host, VM, and transport verification gate.
	SuiteAll = "all"
	// SuiteHost selects host custody, vfkit confinement, and LaunchDaemon gates.
	SuiteHost = "host"
	// SuiteTransport selects Darwin pf, guest nftables, WireGuard, and maint gates.
	SuiteTransport = "transport"

	// GateVH0 verifies host custody, canonical spec, and LaunchDaemon hygiene.
	GateVH0 = "V-H0"
	// GateVH1 verifies headless single-NIC vfkit confinement and Unix socket type.
	GateVH1 = "V-H1"
	// GateVH2 verifies all three LaunchDaemons and active WireGuard utun state.
	GateVH2 = "V-H2"
	// GateVN1 verifies Darwin pf 3-condition readiness and fail-closed ingress parity.
	GateVN1 = "V-N1"
	// GateVN1c verifies guest nftables 4-chain policy drop and WireGuard-only sshd.
	GateVN1c = "V-N1c"
	// GateVN1d verifies guest WireGuard peer parity and operator-only closed state.
	GateVN1d = "V-N1d"
	// GateVN5 verifies guest lease-sync/maint timers, clean maint sets, and sysctls.
	GateVN5 = "V-N5"

	defaultPSBin        = "/bin/ps"
	defaultLaunchctlBin = "/bin/launchctl"
)

var (
	hostGates      = []string{GateVH0, GateVH1, GateVH2}
	transportGates = []string{GateVN1, GateVN1c, GateVN1d, GateVN5}
	allGates       = []string{GateVH0, GateVH1, GateVH2, GateVN1, GateVN1c, GateVN1d, GateVN5}
)

// FileReader reads raw bytes from a host filesystem path.
type FileReader func(path string) ([]byte, error)

// FileStatter inspects file metadata without following symlinks (os.Lstat semantics).
type FileStatter func(path string) (os.FileInfo, error)

// Verifier executes WP1.1 host, VM, and transport verification gates using
// injectable host and command boundaries for deterministic testing.
type Verifier struct {
	VMPaths          vm.HostPaths
	TransportPaths   transport.Paths
	Runner           transport.CmdRunner
	ReadFile         FileReader
	Stat             FileStatter
	CheckOwnership   bool
	ExpectedIdentity vm.HostIdentity
	LookupIdentity   vm.LookupIdentityFunc
	Logger           *slog.Logger
	PSBin            string
	LaunchctlBin     string
}

// NewVerifier creates a Verifier populated with production macOS defaults.
func NewVerifier(
	vmPaths vm.HostPaths,
	transportPaths transport.Paths,
	runner transport.CmdRunner,
	logger *slog.Logger,
) *Verifier {
	if runner == nil {
		runner = transport.OSCmdRunner{}
	}
	return &Verifier{
		VMPaths:        vmPaths,
		TransportPaths: transportPaths,
		Runner:         runner,
		ReadFile:       readRegularFile,
		Stat:           os.Lstat,
		CheckOwnership: os.Geteuid() == 0,
		LookupIdentity: vm.DefaultLookupIdentity,
		Logger:         logger,
		PSBin:          defaultPSBin,
		LaunchctlBin:   defaultLaunchctlBin,
	}
}

// ResolveSuite maps a suite name ("all", "host", "transport") or single WP1.1
// gate ID to an ordered slice of gate IDs, rejecting unknown targets.
func ResolveSuite(suite string) ([]string, error) {
	trimmed := strings.TrimSpace(suite)
	if trimmed == "" || trimmed == SuiteAll {
		return append([]string(nil), allGates...), nil
	}
	switch trimmed {
	case SuiteHost:
		return append([]string(nil), hostGates...), nil
	case SuiteTransport:
		return append([]string(nil), transportGates...), nil
	case GateVH0, GateVH1, GateVH2, GateVN1, GateVN1c, GateVN1d, GateVN5:
		return []string{trimmed}, nil
	default:
		return nil, fmt.Errorf(
			"unknown verification suite %q (valid: all, host, transport, %s)",
			suite, strings.Join(allGates, ", "),
		)
	}
}

// Run executes all WP1.1 verification gates selected by suite and returns a
// structured Report. Unknown suite names return an error before running checks.
func (v *Verifier) Run(ctx context.Context, suite string) (*Report, error) {
	log := v.logger().With("func", "Verifier.Run")
	gates, err := ResolveSuite(suite)
	if err != nil {
		return nil, err
	}
	normSuite := strings.TrimSpace(suite)
	if normSuite == "" {
		normSuite = SuiteAll
	}
	report := &Report{
		Suite:   normSuite,
		Results: make([]CheckResult, 0, len(gates)),
	}
	for _, id := range gates {
		res := v.runGate(ctx, id)
		report.add(res)
		log.Info("verification gate completed", "gate", res.ID, "status", string(res.Status))
	}
	return report, nil
}

func (v *Verifier) runGate(ctx context.Context, id string) CheckResult {
	switch id {
	case GateVH0:
		return v.checkVH0()
	case GateVH1:
		return v.checkVH1(ctx)
	case GateVH2:
		return v.checkVH2(ctx)
	case GateVN1:
		return v.checkVN1(ctx)
	case GateVN1c:
		return v.checkVN1c(ctx)
	case GateVN1d:
		return v.checkVN1d(ctx)
	case GateVN5:
		return v.checkVN5(ctx)
	default:
		return failResult(id, "Unknown gate", fmt.Errorf("unsupported verification gate %q", id))
	}
}

func (v *Verifier) vmPaths() vm.HostPaths {
	p := v.VMPaths
	d := vm.DefaultHostPaths()
	if p.StateDir == "" {
		p.StateDir = d.StateDir
	}
	if p.RootRunDir == "" {
		p.RootRunDir = d.RootRunDir
	}
	if p.VMRunDir == "" {
		p.VMRunDir = d.VMRunDir
	}
	if p.PhaseADir == "" {
		p.PhaseADir = d.PhaseADir
	}
	if p.LaunchDaemonsDir == "" {
		p.LaunchDaemonsDir = d.LaunchDaemonsDir
	}
	if p.BerthBinary == "" {
		p.BerthBinary = d.BerthBinary
	}
	return p
}

func (v *Verifier) transportPaths() transport.Paths {
	p := v.TransportPaths
	d := transport.DefaultPaths()
	fillIfEmpty(&p.StateDir, d.StateDir)
	fillIfEmpty(&p.RunDir, d.RunDir)
	fillIfEmpty(&p.ClusterSpec, d.ClusterSpec)
	fillIfEmpty(&p.IngressOpen, d.IngressOpen)
	fillIfEmpty(&p.K8sAPICA, d.K8sAPICA)
	fillIfEmpty(&p.HostSSHKey, d.HostSSHKey)
	fillIfEmpty(&p.GuestKnownHosts, d.GuestKnownHosts)
	fillIfEmpty(&p.HostWGPrivateKey, d.HostWGPrivateKey)
	fillIfEmpty(&p.HostWGPublicKey, d.HostWGPublicKey)
	fillIfEmpty(&p.GuestWGPublicKey, d.GuestWGPublicKey)
	fillIfEmpty(&p.PFConf, d.PFConf)
	fillIfEmpty(&p.PFAnchor, d.PFAnchor)
	fillIfEmpty(&p.DHCPDLeases, d.DHCPDLeases)
	fillIfEmpty(&p.WGUtunRaw, d.WGUtunRaw)
	fillIfEmpty(&p.WGUtun, d.WGUtun)
	fillIfEmpty(&p.HostSudoers, d.HostSudoers)
	fillIfEmpty(&p.PFctlBin, d.PFctlBin)
	fillIfEmpty(&p.IfconfigBin, d.IfconfigBin)
	fillIfEmpty(&p.RouteBin, d.RouteBin)
	fillIfEmpty(&p.SysctlBin, d.SysctlBin)
	fillIfEmpty(&p.SSHBin, d.SSHBin)
	fillIfEmpty(&p.WGBin, d.WGBin)
	fillIfEmpty(&p.WireGuardGoBin, d.WireGuardGoBin)
	fillIfEmpty(&p.HostBerthBin, d.HostBerthBin)
	return p
}

func fillIfEmpty(dst *string, fallback string) {
	if *dst == "" {
		*dst = fallback
	}
}

func (v *Verifier) runner() transport.CmdRunner {
	if v.Runner != nil {
		return v.Runner
	}
	return transport.OSCmdRunner{}
}

func (v *Verifier) readFile(path string) ([]byte, error) {
	if v.ReadFile != nil {
		return v.ReadFile(path)
	}
	return readRegularFile(path)
}

func readRegularFile(path string) ([]byte, error) {
	const maxReadBytes = 1 << 20
	if path == "" {
		return nil, errors.New("file path must not be empty")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if fd < 0 {
		return nil, fmt.Errorf("open %q: invalid file descriptor", path)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxReadBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxReadBytes {
		return nil, fmt.Errorf("%q exceeds %d bytes", path, maxReadBytes)
	}
	return data, nil
}

func (v *Verifier) stat(path string) (os.FileInfo, error) {
	if v.Stat != nil {
		return v.Stat(path)
	}
	return os.Lstat(path)
}

func (v *Verifier) psBin() string {
	if v.PSBin != "" {
		return v.PSBin
	}
	return defaultPSBin
}

func (v *Verifier) launchctlBin() string {
	if v.LaunchctlBin != "" {
		return v.LaunchctlBin
	}
	return defaultLaunchctlBin
}

func (v *Verifier) logger() *slog.Logger {
	if v.Logger != nil {
		return v.Logger
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func (v *Verifier) loadClusterSpec(path string) (*config.ClusterSpec, error) {
	spec, err := config.LoadPersisted(path)
	if err != nil {
		return nil, fmt.Errorf("validate cluster spec %q: %w", path, err)
	}
	return spec, nil
}

func (v *Verifier) resolveExpectedIdentity() (vm.HostIdentity, error) {
	if !v.CheckOwnership {
		return vm.HostIdentity{}, nil
	}
	if v.ExpectedIdentity != (vm.HostIdentity{}) {
		return v.ExpectedIdentity, nil
	}
	lookup := v.LookupIdentity
	if lookup == nil {
		lookup = vm.DefaultLookupIdentity
	}
	svcUID, svcGID, err := lookup(vm.DefaultServiceUser, vm.DefaultServiceGroup)
	if err != nil {
		return vm.HostIdentity{}, fmt.Errorf("resolve %s service identity: %w", vm.DefaultServiceUser, err)
	}
	return vm.HostIdentity{
		RootUID:    0,
		WheelGID:   0,
		ServiceUID: svcUID,
		ServiceGID: svcGID,
	}, nil
}
