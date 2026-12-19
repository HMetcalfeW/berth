package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/distro"
	"berth.io/berth/internal/security"
	"berth.io/berth/internal/transport"
	"berth.io/berth/internal/verify"
	"berth.io/berth/internal/vm"
)

type vmService interface {
	UpPhaseA(ctx context.Context, spec *config.ClusterSpec, opts vm.UpPhaseAOptions) error
	Stop(ctx context.Context, opts vm.StopOptions) error
	Start(ctx context.Context) error
	Destroy(ctx context.Context, opts vm.DestroyOptions) error
}

type transportService interface {
	SpecSync(ctx context.Context, specPath string) error
	IngressOpen(ctx context.Context) error
	IngressClose(ctx context.Context) error
	MaintOpen(ctx context.Context, mode string, ttlSeconds int) error
	MaintClose(ctx context.Context) error
	ImageImport(ctx context.Context, tarballPath, tag string) error
	ImagePrePull(ctx context.Context, digestRef string) error
	ImageRetag(ctx context.Context, tag, digest string) error
	ImageReclaim(ctx context.Context) error
}

type verifyService interface {
	Run(ctx context.Context, suite string) (*verify.Report, error)
}

type daemonRunner interface {
	Run(ctx context.Context) error
}

type phaseAKeyMaterial struct {
	OperatorSSHPubKey   string
	GuestSSHHostPrivKey string
	GuestSSHHostPubKey  string
	HostWGPublicKey     string
	GuestWGPrivateKey   string
	GuestWGPublicKey    string
}

type deps struct {
	vmPaths           vm.HostPaths
	logger            *slog.Logger
	newVM             func(closeIngress vm.CloseIngressFunc, reconcileClosedPF vm.ReconcileClosedPFFunc, pfReady vm.PFReadyFunc) vmService
	newTransport      func() transportService
	newVerifier       func(pkiDir string) verifyService
	newVMSup          func(spec *config.ClusterSpec, sigCh <-chan os.Signal) (daemonRunner, error)
	newPFSup          func(tick time.Duration) daemonRunner
	newWGSup          func() daemonRunner
	ensureKeys        func(ctx context.Context) (phaseAKeyMaterial, error)
	commitGuestKeys   func(spec *config.ClusterSpec, keys phaseAKeyMaterial) error
	verifyK3sBin      func(path, expectedSHA string) error
	verifyHelmBin     func(path, expectedSHA string) error
	runPhaseB         func(ctx context.Context, spec *config.ClusterSpec, k3sBin, k3sSHA256, helmBin, helmSHA256 string) error
	reconcileClosedPF vm.ReconcileClosedPFFunc
	pfReady           vm.PFReadyFunc
	notifyContext     func(parent context.Context, signals ...os.Signal) (context.Context, context.CancelFunc)
	signalChannel     func() (<-chan os.Signal, func())
	now               func() time.Time
}

const usageText = `berth - standalone single-node Apple Silicon Kubernetes VM kit

Usage:
  berth <command> [flags] [args]

Commands:
  version                                 Print build version
  up         --spec <path> (--image <raw> | --tarball <tar>) --image-sha256 <64-hex> [--k3s-bin <path> --k3s-sha256 <64-hex>] [--helm-bin <path>] [--helm-sha256 <64-hex>] [--skip-phase-b] [--phase-a-timeout <dur>] [--skip-user-provision]
  vm-exec                                 Run io.berth.vm LaunchDaemon supervisor
  pf-exec    [--tick <dur>]               Run io.berth.pf LaunchDaemon supervisor
  wg-exec                                 Run io.berth.wg LaunchDaemon supervisor
  stop       [--timeout <dur>]            Gracefully stop the guest VM
  start                                   Start the guest VM via launchd
  destroy    [--force] [--quarantine-dir <path>] [--timeout <dur>]
  spec       sync <ClusterSpec>           Validate and sync ClusterSpec to root custody
  ingress    open | close                 Open or close external WireGuard ingress (zero-arg)
  maint      open --mode pull|apt [--ttl <sec>] | close
  image      import <tarball> <tag> | pre-pull <@sha256-ref> | retag <tag> <@sha256> | reclaim
  pki        init [--force] | issue | inspect | verify
  verify     [--suite all|host|transport|cluster|<V-ID>] [--pki-dir <dir>] [--json]
  help                                    Show this help message
`

func run(ctx context.Context, args []string, stdout, stderr io.Writer, d deps) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usageText)
		return 1
	}
	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "help", "--help", "-h":
		_, _ = io.WriteString(stdout, usageText)
		return 0
	case "verify":
		return runVerify(ctx, rest, stdout, stderr, d)
	}

	if err := dispatch(ctx, cmd, rest, stdout, d); err != nil {
		_, _ = fmt.Fprintf(stderr, "berth: %v\n", err)
		return 1
	}
	return 0
}

func dispatch(ctx context.Context, cmd string, args []string, stdout io.Writer, d deps) error {
	switch cmd {
	case "version":
		return runVersion(args, stdout)
	case "up":
		return runUp(ctx, args, d)
	case "vm-exec":
		return runVMExec(ctx, args, d)
	case "pf-exec":
		return runPFExec(ctx, args, d)
	case "wg-exec":
		return runWGExec(ctx, args, d)
	case "stop":
		return runStop(ctx, args, d)
	case "start":
		return runStart(ctx, args, d)
	case "destroy":
		return runDestroy(ctx, args, d)
	case "spec":
		return runSpec(ctx, args, d)
	case "ingress":
		return runIngress(ctx, args, d)
	case "maint":
		return runMaint(ctx, args, d)
	case "image":
		return runImage(ctx, args, d)
	case "pki":
		return runPKI(args, stdout, d)
	default:
		return fmt.Errorf("unknown command %q (run 'berth help' for usage)", cmd)
	}
}

func runVersion(args []string, stdout io.Writer) error {
	if len(args) != 0 {
		return errors.New("version accepts no arguments")
	}
	_, err := fmt.Fprintf(stdout, "berth %s\n", version)
	return err
}

func runUp(ctx context.Context, args []string, d deps) error {
	log := d.log().With("func", "runUp")
	fs := newFlagSet("up")
	specPath := fs.String("spec", "", "path to ClusterSpec YAML or JSON file")
	imagePath := fs.String("image", "", "path to raw Ubuntu ARM64 cloud image")
	tarballPath := fs.String("tarball", "", "path to Ubuntu ARM64 release tarball")
	imageSHA256 := fs.String("image-sha256", "", "required 64-hex SHA-256 digest of source image or tarball")
	k3sBin := fs.String("k3s-bin", "", "optional path to SHA-256-verified k3s-arm64 binary for Phase B")
	k3sSHA256 := fs.String("k3s-sha256", "", "required 64-hex SHA-256 digest of --k3s-bin")
	helmBin := fs.String("helm-bin", defaultHelmBin, "clean absolute path to helm binary for Phase B Cilium rendering")
	helmSHA256 := fs.String("helm-sha256", "", "optional 64-hex SHA-256 digest of --helm-bin (required under root for non-root-owned binaries)")
	skipPhaseB := fs.Bool("skip-phase-b", false, "skip Phase B k3s/Cilium/admission bootstrap")
	phaseATimeout := fs.Duration("phase-a-timeout", 0, "hard deadline for Phase A first-boot prep")
	skipUserProvision := fs.Bool("skip-user-provision", false, "skip dscl provisioning of _berth service account")
	if err := parseFlagsNoTrailing(fs, args); err != nil {
		return err
	}
	if err := validateUpFlags(*specPath, *imagePath, *tarballPath, *imageSHA256, *k3sBin, *k3sSHA256, *helmBin, *helmSHA256, *phaseATimeout); err != nil {
		return err
	}
	spec, err := config.LoadFile(*specPath)
	if err != nil {
		return fmt.Errorf("load cluster spec: %w", err)
	}
	phaseBEnabled := *k3sBin != "" && !*skipPhaseB
	if phaseBEnabled {
		verifyFn := d.verifyK3sBin
		if verifyFn == nil {
			verifyFn = verifyRegularFileSHA256
		}
		if err := verifyFn(*k3sBin, *k3sSHA256); err != nil {
			return fmt.Errorf("verify --k3s-bin: %w", err)
		}
		verifyHelmFn := d.verifyHelmBin
		if verifyHelmFn == nil {
			verifyHelmFn = verifyHelmBinary
		}
		if err := verifyHelmFn(*helmBin, *helmSHA256); err != nil {
			return fmt.Errorf("verify --helm-bin: %w", err)
		}
	}
	keys, err := d.ensureKeys(ctx)
	if err != nil {
		return fmt.Errorf("prepare Phase A identity keys: %w", err)
	}
	phaseAInputs, err := buildPhaseAInputs(spec, keys, phaseBEnabled, *k3sSHA256)
	if err != nil {
		return err
	}
	vmSvc := d.newVM(nil, nil, d.pfReady)
	err = vmSvc.UpPhaseA(ctx, spec, vm.UpPhaseAOptions{
		SourceRawImagePath: *imagePath,
		TarballPath:        *tarballPath,
		ImageSHA256:        *imageSHA256,
		PhaseAInputs:       phaseAInputs,
		OnPhaseAVerified: func(context.Context) error {
			return d.commitGuestKeys(spec, keys)
		},
		Timeout:           *phaseATimeout,
		SkipUserProvision: *skipUserProvision,
	})
	if err != nil {
		return err
	}
	if !phaseBEnabled {
		log.Info("Phase B skipped", "cluster", spec.Metadata.Name)
		return nil
	}
	if d.runPhaseB == nil {
		return errors.New("phase B bootstrap runner is not configured")
	}
	if err := d.runPhaseB(ctx, spec, *k3sBin, *k3sSHA256, *helmBin, *helmSHA256); err != nil {
		return fmt.Errorf("phase B bootstrap: %w", err)
	}
	log.Info("Phase A and Phase B cluster bootstrap complete", "cluster", spec.Metadata.Name)
	return nil
}

func validateUpFlags(specPath, imagePath, tarballPath, imageSHA256, k3sBin, k3sSHA256, helmBin, helmSHA256 string, timeout time.Duration) error {
	if specPath == "" {
		return errors.New("up requires --spec <path>")
	}
	if (imagePath == "" && tarballPath == "") || (imagePath != "" && tarballPath != "") {
		return errors.New("up requires exactly one of --image <raw-path> or --tarball <tar-path>")
	}
	if imageSHA256 == "" {
		return errors.New("up requires --image-sha256 <64-hex>")
	}
	if err := validateCleanAbsPath("up --helm-bin", helmBin); err != nil {
		return err
	}
	if helmSHA256 != "" && !isLowerHex64(helmSHA256) {
		return errors.New("up --helm-sha256 must be 64 lowercase hex characters")
	}
	if k3sSHA256 != "" && k3sBin == "" {
		return errors.New("up --k3s-sha256 requires --k3s-bin <path>")
	}
	if k3sBin != "" {
		if err := validateCleanAbsPath("up --k3s-bin", k3sBin); err != nil {
			return err
		}
		if !isLowerHex64(k3sSHA256) {
			return errors.New("up requires 64-lowercase-hex --k3s-sha256 when --k3s-bin is set")
		}
	}
	if timeout < 0 {
		return errors.New("--phase-a-timeout must not be negative")
	}
	return nil
}

func validateCleanAbsPath(label, p string) error {
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, " \t\r\n") {
		return fmt.Errorf("%s %q must be a clean absolute path", label, p)
	}
	return nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func buildPhaseAInputs(spec *config.ClusterSpec, keys phaseAKeyMaterial, includePhaseB bool, k3sSHA256 string) (vm.PhaseAInputs, error) {
	artifacts, err := transport.RenderGuestBundle(spec, transport.GuestKeys{
		GuestWGPrivateKey: keys.GuestWGPrivateKey,
		HostWGPublicKey:   keys.HostWGPublicKey,
		IngressOpen:       false,
	})
	if err != nil {
		return vm.PhaseAInputs{}, fmt.Errorf("render guest transport bundle: %w", err)
	}
	wgConf, extraFiles, err := translateGuestBundle(artifacts)
	if err != nil {
		return vm.PhaseAInputs{}, err
	}
	postCmds := phaseAPostCommands()
	if includePhaseB {
		phaseBFiles, extraCmds, err := buildPhaseBGuestFiles(spec, k3sSHA256)
		if err != nil {
			return vm.PhaseAInputs{}, err
		}
		extraFiles = append(extraFiles, phaseBFiles...)
		postCmds = append(postCmds, extraCmds...)
	}
	nonce, err := vm.GenerateNonce()
	if err != nil {
		return vm.PhaseAInputs{}, err
	}
	return vm.PhaseAInputs{
		OperatorSSHPublicKey: keys.OperatorSSHPubKey,
		GuestSSHHostPrivKey:  keys.GuestSSHHostPrivKey,
		GuestSSHHostPubKey:   keys.GuestSSHHostPubKey,
		CompletionNonce:      nonce,
		GuestWireGuardConfig: wgConf,
		ExtraFiles:           extraFiles,
		PostCommands:         postCmds,
	}, nil
}

func buildPhaseBGuestFiles(spec *config.ClusterSpec, k3sSHA256 string) ([]vm.GuestFile, []string, error) {
	distroFiles, err := distro.RenderDistroGuestFiles(spec, k3sSHA256)
	if err != nil {
		return nil, nil, fmt.Errorf("render guest distro bundle: %w", err)
	}
	files := make([]vm.GuestFile, 0, len(distroFiles)+2)
	for _, art := range distroFiles {
		files = append(files, vm.GuestFile{
			Path:    art.Path,
			Mode:    fmt.Sprintf("%04o", art.Mode.Perm()),
			Content: art.Content,
		})
	}
	files = append(files, vm.GuestFile{
		Path:    security.PSAConfigPath,
		Mode:    "0600",
		Content: security.RenderPSAConfig(),
	})
	aaProfiles, err := security.RenderAppArmorProfiles(spec)
	if err != nil {
		return nil, nil, fmt.Errorf("render AppArmor profiles: %w", err)
	}
	for _, prof := range aaProfiles {
		files = append(files, vm.GuestFile{
			Path:    prof.Path,
			Mode:    "0644",
			Content: prof.Content,
		})
	}
	var postCmds []string
	aaUnit, err := security.RenderAppArmorLoaderUnit(spec)
	if err != nil {
		return nil, nil, fmt.Errorf("render AppArmor loader unit: %w", err)
	}
	if aaUnit != "" {
		files = append(files, vm.GuestFile{
			Path:    security.AppArmorLoaderUnitPath,
			Mode:    "0644",
			Content: aaUnit,
		})
		postCmds = append(postCmds, "systemctl enable berth-apparmor-userns.service")
	}
	return files, postCmds, nil
}

func runVMExec(ctx context.Context, args []string, d deps) error {
	log := d.log().With("func", "runVMExec")
	if len(args) != 0 {
		return errors.New("vm-exec accepts no arguments")
	}
	spec, err := config.LoadPersisted(d.vmPaths.ClusterSpecPath())
	if err != nil {
		return fmt.Errorf("load persisted cluster spec: %w", err)
	}
	sigCh, stopSig := d.signalChannel()
	defer stopSig()
	sup, err := d.newVMSup(spec, sigCh)
	if err != nil {
		return err
	}
	log.Info("starting io.berth.vm supervisor", "cluster", spec.Metadata.Name)
	return sup.Run(ctx)
}

func runPFExec(ctx context.Context, args []string, d deps) error {
	log := d.log().With("func", "runPFExec")
	fs := newFlagSet("pf-exec")
	tick := fs.Duration("tick", 0, "periodic PF reconciliation interval")
	if err := parseFlagsNoTrailing(fs, args); err != nil {
		return err
	}
	if *tick < 0 {
		return errors.New("--tick must not be negative")
	}
	sigCtx, cancel := d.notifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	log.Info("starting io.berth.pf supervisor", "tick", tick.String())
	return d.newPFSup(*tick).Run(sigCtx)
}

func runWGExec(ctx context.Context, args []string, d deps) error {
	log := d.log().With("func", "runWGExec")
	if len(args) != 0 {
		return errors.New("wg-exec accepts no arguments")
	}
	sigCtx, cancel := d.notifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	log.Info("starting io.berth.wg supervisor")
	return d.newWGSup().Run(sigCtx)
}

func runStop(ctx context.Context, args []string, d deps) error {
	fs := newFlagSet("stop")
	timeout := fs.Duration("timeout", 0, "bounded graceful shutdown timeout")
	if err := parseFlagsNoTrailing(fs, args); err != nil {
		return err
	}
	if *timeout < 0 {
		return errors.New("--timeout must not be negative")
	}
	return d.newVM(nil, nil, d.pfReady).Stop(ctx, vm.StopOptions{Timeout: *timeout})
}

func runStart(ctx context.Context, args []string, d deps) error {
	if len(args) != 0 {
		return errors.New("start accepts no arguments")
	}
	return d.newVM(nil, nil, d.pfReady).Start(ctx)
}

func runDestroy(ctx context.Context, args []string, d deps) error {
	fs := newFlagSet("destroy")
	force := fs.Bool("force", false, "host-only emergency destruction without guest SSH")
	quarantineDir := fs.String("quarantine-dir", "", "same-filesystem directory to move retired VM disks into")
	timeout := fs.Duration("timeout", 0, "bounded stop timeout before disk retirement")
	if err := parseFlagsNoTrailing(fs, args); err != nil {
		return err
	}
	if *timeout < 0 {
		return errors.New("--timeout must not be negative")
	}
	trSvc := d.newTransport()
	vmSvc := d.newVM(trSvc.IngressClose, d.reconcileClosedPF, d.pfReady)
	return vmSvc.Destroy(ctx, vm.DestroyOptions{
		Force:         *force,
		QuarantineDir: *quarantineDir,
		StopTimeout:   *timeout,
	})
}

func runSpec(ctx context.Context, args []string, d deps) error {
	if len(args) == 0 {
		return errors.New("spec requires subcommand: sync <ClusterSpec>")
	}
	if args[0] != "sync" {
		return fmt.Errorf("unknown spec subcommand %q (expected sync)", args[0])
	}
	if len(args) != 2 || args[1] == "" {
		return errors.New("spec sync requires exactly one argument: <ClusterSpec>")
	}
	return d.newTransport().SpecSync(ctx, args[1])
}

func runIngress(ctx context.Context, args []string, d deps) error {
	if len(args) == 0 {
		return errors.New("ingress requires subcommand: open or close")
	}
	// Match the zero-wildcard /etc/sudoers.d/berth-operator contract strictly:
	// neither open nor close permits any extra positional argument or flag.
	switch args[0] {
	case "open":
		if len(args) != 1 {
			return errors.New("ingress open accepts no arguments or flags")
		}
		return d.newTransport().IngressOpen(ctx)
	case "close":
		if len(args) != 1 {
			return errors.New("ingress close accepts no arguments or flags")
		}
		return d.newTransport().IngressClose(ctx)
	default:
		return fmt.Errorf("unknown ingress subcommand %q (expected open or close)", args[0])
	}
}

func runMaint(ctx context.Context, args []string, d deps) error {
	if len(args) == 0 {
		return errors.New("maint requires subcommand: open or close")
	}
	switch args[0] {
	case "open":
		fs := newFlagSet("maint open")
		mode := fs.String("mode", "", "maintenance mode: pull or apt")
		ttl := fs.Int("ttl", 0, "maintenance window TTL in seconds (1..1800)")
		if err := parseFlagsNoTrailing(fs, args[1:]); err != nil {
			return err
		}
		if *mode == "" {
			return errors.New("maint open requires --mode pull|apt")
		}
		if *ttl < 0 {
			return errors.New("--ttl must not be negative")
		}
		return d.newTransport().MaintOpen(ctx, *mode, *ttl)
	case "close":
		if len(args) != 1 {
			return errors.New("maint close accepts no arguments or flags")
		}
		return d.newTransport().MaintClose(ctx)
	default:
		return fmt.Errorf("unknown maint subcommand %q (expected open or close)", args[0])
	}
}

func runImage(ctx context.Context, args []string, d deps) error {
	if len(args) == 0 {
		return errors.New("image requires subcommand: import, pre-pull, retag, or reclaim")
	}
	trSvc := d.newTransport()
	switch args[0] {
	case "import":
		if len(args) != 3 {
			return errors.New("image import requires exactly 2 arguments: <tarball> <tag>")
		}
		return trSvc.ImageImport(ctx, args[1], args[2])
	case "pre-pull":
		if len(args) != 2 {
			return errors.New("image pre-pull requires exactly 1 argument: <@sha256-ref>")
		}
		return trSvc.ImagePrePull(ctx, args[1])
	case "retag":
		if len(args) != 3 {
			return errors.New("image retag requires exactly 2 arguments: <tag> <@sha256>")
		}
		return trSvc.ImageRetag(ctx, args[1], args[2])
	case "reclaim":
		if len(args) != 1 {
			return errors.New("image reclaim accepts no arguments")
		}
		return trSvc.ImageReclaim(ctx)
	default:
		return fmt.Errorf("unknown image subcommand %q (expected import, pre-pull, retag, or reclaim)", args[0])
	}
}

func runVerify(ctx context.Context, args []string, stdout, stderr io.Writer, d deps) int {
	fs := newFlagSet("verify")
	suite := fs.String("suite", verify.SuiteAll, "verification suite (all, host, transport, cluster, or single gate ID)")
	pkiDir := fs.String("pki-dir", "", "optional Edge PKI directory for V-B-PKI (default: <stateDir>/pki)")
	asJSON := fs.Bool("json", false, "output verification report as JSON")
	if err := parseFlagsNoTrailing(fs, args); err != nil {
		_, _ = fmt.Fprintf(stderr, "berth: %v\n", err)
		return 1
	}
	report, err := d.newVerifier(*pkiDir).Run(ctx, *suite)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "berth: %v\n", err)
		return 1
	}
	var fmtErr error
	if *asJSON {
		fmtErr = report.FormatJSON(stdout)
	} else {
		fmtErr = report.FormatText(stdout)
	}
	if fmtErr != nil {
		_, _ = fmt.Fprintf(stderr, "berth: format verification report: %v\n", fmtErr)
		return 1
	}
	if !report.AllPassed() {
		return 1
	}
	return 0
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parseFlagsNoTrailing(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%s received unexpected positional arguments: %v", fs.Name(), fs.Args())
	}
	return nil
}

func (d deps) log() *slog.Logger {
	if d.logger != nil {
		return d.logger
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func (d deps) nowTime() time.Time {
	if d.now != nil {
		return d.now().UTC()
	}
	return time.Now().UTC()
}
