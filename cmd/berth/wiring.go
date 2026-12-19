package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"berth.io/berth/internal/cni"
	"berth.io/berth/internal/config"
	"berth.io/berth/internal/distro"
	"berth.io/berth/internal/security"
	"berth.io/berth/internal/transport"
	"berth.io/berth/internal/verify"
	"berth.io/berth/internal/vm"
)

const (
	sshKeygenBin            = "/usr/bin/ssh-keygen"
	defaultHelmBin          = "/opt/homebrew/bin/helm"
	defaultCiliumChartRef   = "oci://quay.io/cilium/charts/cilium"
	defaultK8sWaitTimeout   = 2 * time.Minute
	defaultLeaseWaitTimeout = 2 * time.Minute
	defaultLeasePollPeriod  = 2 * time.Second
	k8sCertRefreshLeadTime  = 5 * time.Minute
	maxHelmManifestBytes    = 8 << 20
	maxLeaseFileBytes       = 1 << 20
)

type closingDaemon struct {
	inner  daemonRunner
	closer io.Closer
}

func (d closingDaemon) Run(ctx context.Context) error {
	defer func() {
		if d.closer != nil {
			_ = d.closer.Close()
		}
	}()
	return d.inner.Run(ctx)
}

func defaultDeps(stderr io.Writer) deps {
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	return defaultDepsWith(
		vm.DefaultHostPaths(),
		transport.DefaultPaths(),
		transport.OSCmdRunner{},
		transport.OSCmdRunner{},
		vm.DefaultLookupIdentity,
		logger,
	)
}

func defaultDepsWith(
	vmPaths vm.HostPaths,
	transportPaths transport.Paths,
	cmdRunner transport.CmdRunner,
	starter transport.ProcessStarter,
	lookupID vm.LookupIdentityFunc,
	logger *slog.Logger,
) deps {
	pfReady := makePFReadyFunc(cmdRunner, transportPaths.PFctlBin)
	reconcileClosed := func(ctx context.Context) error {
		return reconcileClosedPF(ctx, transportPaths, cmdRunner, logger)
	}
	return deps{
		vmPaths:           vmPaths,
		logger:            logger,
		pfReady:           pfReady,
		reconcileClosedPF: reconcileClosed,
		newVM: func(closeIngress vm.CloseIngressFunc, reconcileClosedPF vm.ReconcileClosedPFFunc, pfReadyFn vm.PFReadyFunc) vmService {
			ctrl := vm.NewController(vmPaths, logger)
			ctrl.CloseIngress = closeIngress
			ctrl.ReconcileClosedPF = reconcileClosedPF
			ctrl.PFReady = pfReadyFn
			return ctrl
		},
		newTransport: func() transportService {
			return transport.NewController(transportPaths, cmdRunner, logger)
		},
		newVerifier: func(pkiDir string) verifyService {
			v := verify.NewVerifier(vmPaths, transportPaths, cmdRunner, logger)
			v.PKIDir = pkiDir
			return v
		},
		newVMSup: func(spec *config.ClusterSpec, sigCh <-chan os.Signal) (daemonRunner, error) {
			return buildVMSupervisor(vmPaths, spec, sigCh, lookupID, pfReady, logger)
		},
		newPFSup: func(tick time.Duration) daemonRunner {
			k8sHook := &pfK8sHook{
				paths:       transportPaths,
				runner:      cmdRunner,
				logger:      logger,
				waitTimeout: defaultK8sWaitTimeout,
			}
			sup := transport.NewPFSupervisor(transportPaths, cmdRunner, logger, k8sHook)
			if tick > 0 {
				sup.TickInterval = tick
			}
			return sup
		},
		newWGSup: func() daemonRunner {
			return transport.NewWGSupervisor(transportPaths, cmdRunner, starter, logger)
		},
		ensureKeys: func(ctx context.Context) (phaseAKeyMaterial, error) {
			return ensurePhaseAKeys(ctx, vmPaths, transportPaths, cmdRunner, defaultRootChown())
		},
		commitGuestKeys: func(spec *config.ClusterSpec, keys phaseAKeyMaterial) error {
			return commitPhaseAGuestKeys(vmPaths, transportPaths, spec, keys, defaultRootChown())
		},
		verifyK3sBin:  verifyRegularFileSHA256,
		verifyHelmBin: verifyHelmBinary,
		runPhaseB: func(ctx context.Context, spec *config.ClusterSpec, k3sBin, k3sSHA256, helmBin, helmSHA256 string) error {
			return runPhaseBBootstrap(ctx, transportPaths, cmdRunner, logger, spec, k3sBin, k3sSHA256, helmBin, helmSHA256)
		},
		notifyContext: signal.NotifyContext,
		signalChannel: defaultSignalChannel,
		now:           time.Now,
	}
}

func buildVMSupervisor(
	vmPaths vm.HostPaths,
	spec *config.ClusterSpec,
	sigCh <-chan os.Signal,
	lookupID vm.LookupIdentityFunc,
	pfReady vm.PFReadyFunc,
	logger *slog.Logger,
) (daemonRunner, error) {
	svcUID, svcGID, err := lookupID(vm.DefaultServiceUser, vm.DefaultServiceGroup)
	if err != nil {
		return nil, fmt.Errorf("resolve %s service identity: %w", vm.DefaultServiceUser, err)
	}
	errLogFile, err := openAppendLogNoFollow(vmPaths.VFKitErrLogPath())
	if err != nil {
		return nil, fmt.Errorf("open vfkit stderr log: %w", err)
	}
	sup := &vm.Supervisor{
		Paths:          vmPaths,
		Spec:           spec,
		Identity:       vm.HostIdentity{ServiceUID: svcUID, ServiceGID: svcGID},
		DropPrivileges: true,
		ProcessRunner:  vm.ExecProcessRunner{},
		Clock:          vm.RealClock{},
		Chown:          os.Chown,
		PFReady:        pfReady,
		Signals:        sigCh,
		Stderr:         errLogFile,
		Logger:         logger,
	}
	return closingDaemon{inner: sup, closer: errLogFile}, nil
}

func defaultSignalChannel() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	return ch, func() { signal.Stop(ch) }
}

func makePFReadyFunc(runner transport.CmdRunner, pfctlBin string) vm.PFReadyFunc {
	return func(ctx context.Context, strictPreLease bool) error {
		mode := transport.PFReadyAny
		if strictPreLease {
			mode = transport.PFReadyPreLeaseOnly
		}
		return transport.CheckPFReady(ctx, runner, pfctlBin, mode)
	}
}

func reconcileClosedPF(ctx context.Context, paths transport.Paths, runner transport.CmdRunner, logger *slog.Logger) error {
	if _, err := os.Lstat(paths.ClusterSpec); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	// Host-only closed pf reload + 4-tuple external-peer state kill without touching guest SSH.
	return transport.NewController(paths, runner, logger).ForceCloseHostPF(ctx)
}

func translateGuestBundle(artifacts []transport.GuestArtifact) (string, []vm.GuestFile, error) {
	var wgConf string
	extraFiles := make([]vm.GuestFile, 0, len(artifacts))
	for _, art := range artifacts {
		switch art.Path {
		case "/etc/wireguard/wg0.conf":
			wgConf = art.Content
		case "/etc/ssh/sshd_config.d/90-berth.conf", "/etc/systemd/system/ssh.service.d/10-berth-wg.conf":
			// Canonical SSH config and systemd drop-in are emitted by internal/vm Phase A cloud-init.
			continue
		default:
			extraFiles = append(extraFiles, vm.GuestFile{
				Path:    art.Path,
				Mode:    fmt.Sprintf("%04o", art.Mode.Perm()),
				Content: art.Content,
			})
		}
	}
	if strings.TrimSpace(wgConf) == "" {
		return "", nil, errors.New("guest transport bundle did not produce /etc/wireguard/wg0.conf")
	}
	return wgConf, extraFiles, nil
}

func phaseAPostCommands() []string {
	return []string{
		"systemd-tmpfiles --create /etc/tmpfiles.d/berth.conf",
		"/usr/sbin/nft -c -f /etc/nftables.conf",
		"visudo -cf /etc/sudoers.d/berth-op",
		"systemctl enable nftables.service berth-net-sync-boot.service berth-net-sync.path",
	}
}

func defaultRootChown() vm.ChownFunc {
	if os.Geteuid() == 0 {
		return os.Chown
	}
	return nil
}

// ensurePhaseAKeys ensures host-owned operator SSH and host WireGuard keys exist
// without overwriting existing host keys, while generating fresh guest SSH host and
// guest WireGuard keypairs strictly in memory so failed UpPhaseA runs never clobber
// pre-existing wg-guest.pub or guest_known_hosts on disk.
func ensurePhaseAKeys(
	ctx context.Context,
	vmPaths vm.HostPaths,
	tPaths transport.Paths,
	runner transport.CmdRunner,
	chown vm.ChownFunc,
) (phaseAKeyMaterial, error) {
	if err := ensureStateDirExists(vmPaths.StateDir); err != nil {
		return phaseAKeyMaterial{}, err
	}
	opSSHPub, err := ensureOperatorSSHKeypair(ctx, runner, vmPaths.OperatorSSHKeyPath(), vmPaths.OperatorSSHPubKeyPath(), chown)
	if err != nil {
		return phaseAKeyMaterial{}, fmt.Errorf("operator SSH keypair: %w", err)
	}
	hostWGPub, err := ensureWGKeypair(tPaths.HostWGPrivateKey, tPaths.HostWGPublicKey, chown)
	if err != nil {
		return phaseAKeyMaterial{}, fmt.Errorf("host WireGuard keypair: %w", err)
	}
	guestSSHPriv, guestSSHPub, err := generateGuestSSHKeypair(ctx, runner)
	if err != nil {
		return phaseAKeyMaterial{}, fmt.Errorf("guest SSH host keypair: %w", err)
	}
	guestWGPriv, guestWGPub, err := generateGuestWGKeypair()
	if err != nil {
		return phaseAKeyMaterial{}, fmt.Errorf("guest WireGuard keypair: %w", err)
	}
	return phaseAKeyMaterial{
		OperatorSSHPubKey:   strings.TrimSpace(opSSHPub),
		GuestSSHHostPrivKey: guestSSHPriv,
		GuestSSHHostPubKey:  strings.TrimSpace(guestSSHPub),
		HostWGPublicKey:     hostWGPub,
		GuestWGPrivateKey:   guestWGPriv,
		GuestWGPublicKey:    guestWGPub,
	}, nil
}

// commitPhaseAGuestKeys atomically persists ONLY the guest public identity files
// (wg-guest.pub and guest_known_hosts) with root:wheel ownership once Phase A verifies.
func commitPhaseAGuestKeys(
	vmPaths vm.HostPaths,
	tPaths transport.Paths,
	spec *config.ClusterSpec,
	keys phaseAKeyMaterial,
	chown vm.ChownFunc,
) error {
	if err := transport.ValidateWGKey(keys.GuestWGPublicKey); err != nil {
		return fmt.Errorf("invalid guest WireGuard public key: %w", err)
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return err
	}
	// Explicitly chown 0:0 to defeat macOS BSD VFS GID inheritance from 0710 root:_berth /var/db/berth.
	if err := vm.WriteFileAtomicOwned(tPaths.GuestWGPublicKey, []byte(keys.GuestWGPublicKey+"\n"), 0o644, 0, 0, chown); err != nil {
		return fmt.Errorf("write guest WireGuard public key %q: %w", tPaths.GuestWGPublicKey, err)
	}
	knownHostsLine := guestVPN.String() + " " + strings.TrimSpace(keys.GuestSSHHostPubKey) + "\n"
	if err := vm.WriteFileAtomicOwned(vmPaths.GuestKnownHostsPath(), []byte(knownHostsLine), 0o600, 0, 0, chown); err != nil {
		return fmt.Errorf("write guest_known_hosts: %w", err)
	}
	return nil
}

func generateGuestWGKeypair() (priv, pub string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate guest X25519 keypair: %w", err)
	}
	priv = base64.StdEncoding.EncodeToString(key.Bytes())
	pub = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	return priv, pub, nil
}

func generateGuestSSHKeypair(ctx context.Context, runner transport.CmdRunner) (priv, pub string, err error) {
	if runner == nil {
		return "", "", errors.New("command runner is required to generate guest SSH keypair")
	}
	tmpDir, err := os.MkdirTemp("", "berth-guest-ssh-*")
	if err != nil {
		return "", "", fmt.Errorf("create temp keygen dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	privPath := filepath.Join(tmpDir, "host_ed25519")
	pubPath := privPath + ".pub"
	_, err = runner.Run(ctx, transport.CmdSpec{
		Name: sshKeygenBin,
		Args: []string{"-q", "-t", "ed25519", "-N", "", "-C", "berth-guest", "-f", privPath},
	})
	if err != nil {
		return "", "", fmt.Errorf("ssh-keygen guest host key: %w", err)
	}
	privData, err := readRegularNoFollow(privPath)
	if err != nil {
		return "", "", fmt.Errorf("read generated guest host private key: %w", err)
	}
	pubData, err := readRegularNoFollow(pubPath)
	if err != nil {
		return "", "", fmt.Errorf("read generated guest host public key: %w", err)
	}
	return string(privData), string(pubData), nil
}

func ensureStateDirExists(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return os.MkdirAll(dir, 0o710)
	}
	if err != nil {
		return fmt.Errorf("stat state dir %q: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("state dir %q must be a real directory", dir)
	}
	return nil
}

func ensureOperatorSSHKeypair(ctx context.Context, runner transport.CmdRunner, privPath, pubPath string, chown vm.ChownFunc) (string, error) {
	_, privErr := readRegularNoFollow(privPath)
	pubData, pubErr := readRegularNoFollow(pubPath)
	if privErr == nil && pubErr == nil {
		return string(pubData), nil
	}
	if privErr != nil && !errors.Is(privErr, os.ErrNotExist) {
		return "", fmt.Errorf("read existing private key %q: %w", privPath, privErr)
	}
	if pubErr != nil && !errors.Is(pubErr, os.ErrNotExist) {
		return "", fmt.Errorf("read existing public key %q: %w", pubPath, pubErr)
	}
	if runner == nil {
		return "", errors.New("command runner is required to generate SSH keypair")
	}
	_ = os.Remove(privPath)
	_ = os.Remove(pubPath)
	_, err := runner.Run(ctx, transport.CmdSpec{
		Name: sshKeygenBin,
		Args: []string{"-q", "-t", "ed25519", "-N", "", "-C", "berth-op", "-f", privPath},
	})
	if err != nil {
		return "", fmt.Errorf("ssh-keygen %q: %w", privPath, err)
	}
	if err := applyRootKeyCustody(privPath, 0o400, chown); err != nil {
		return "", err
	}
	if err := applyRootKeyCustody(pubPath, 0o644, chown); err != nil {
		return "", err
	}
	if _, err := readRegularNoFollow(privPath); err != nil {
		return "", fmt.Errorf("read generated private key %q: %w", privPath, err)
	}
	pubData, err = readRegularNoFollow(pubPath)
	if err != nil {
		return "", fmt.Errorf("read generated public key %q: %w", pubPath, err)
	}
	return string(pubData), nil
}

func applyRootKeyCustody(path string, mode os.FileMode, chown vm.ChownFunc) error {
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("chmod %q: %w", path, err)
	}
	// Defeat macOS BSD VFS GID inheritance from 0710 root:_berth /var/db/berth.
	if chown != nil {
		if err := chown(path, 0, 0); err != nil {
			return fmt.Errorf("chown %q: %w", path, err)
		}
	}
	return nil
}

func ensureWGKeypair(privPath, pubPath string, chown vm.ChownFunc) (pub string, err error) {
	privData, privErr := readRegularNoFollow(privPath)
	pubData, pubErr := readRegularNoFollow(pubPath)
	if privErr == nil && pubErr == nil {
		priv := strings.TrimSpace(string(privData))
		pub = strings.TrimSpace(string(pubData))
		if err := transport.ValidateWGKey(priv); err != nil {
			return "", fmt.Errorf("invalid existing private key %q: %w", privPath, err)
		}
		if err := transport.ValidateWGKey(pub); err != nil {
			return "", fmt.Errorf("invalid existing public key %q: %w", pubPath, err)
		}
		return pub, nil
	}
	if privErr != nil && !errors.Is(privErr, os.ErrNotExist) {
		return "", fmt.Errorf("read existing private key %q: %w", privPath, privErr)
	}
	if pubErr != nil && !errors.Is(pubErr, os.ErrNotExist) {
		return "", fmt.Errorf("read existing public key %q: %w", pubPath, pubErr)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate X25519 keypair: %w", err)
	}
	priv := base64.StdEncoding.EncodeToString(key.Bytes())
	pub = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	if err := vm.WriteFileAtomicOwned(privPath, []byte(priv+"\n"), 0o600, 0, 0, chown); err != nil {
		return "", fmt.Errorf("write WireGuard private key %q: %w", privPath, err)
	}
	if err := vm.WriteFileAtomicOwned(pubPath, []byte(pub+"\n"), 0o644, 0, 0, chown); err != nil {
		return "", fmt.Errorf("write WireGuard public key %q: %w", pubPath, err)
	}
	return pub, nil
}

func openAppendLogNoFollow(path string) (*os.File, error) {
	const logPerm os.FileMode = 0o600
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(logPerm))
	if err != nil {
		return nil, err
	}
	if fd < 0 {
		return nil, fmt.Errorf("open %q: invalid file descriptor", path)
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	if err := f.Chmod(logPerm); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func readRegularNoFollow(path string) ([]byte, error) {
	return readRegularNoFollowWithLimit(path, 64*1024)
}

func readRegularNoFollowWithLimit(path string, maxBytes int64) ([]byte, error) {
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
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%q exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}

func verifyRegularFileSHA256(path, expectedSHA string) error {
	if err := validateCleanAbsPath("k3s binary", path); err != nil {
		return err
	}
	if !isLowerHex64(expectedSHA) {
		return errors.New("expected SHA-256 must be 64 lowercase hex characters")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open %q: %w", path, err)
	}
	if fd < 0 {
		return fmt.Errorf("open %q: invalid file descriptor", path)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%q must be a regular file", path)
	}
	if info.Size() <= 0 {
		return fmt.Errorf("%q must not be empty", path)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash %q: %w", path, err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != expectedSHA {
		return fmt.Errorf("SHA-256 mismatch for %q: got %s, want %s", path, got, expectedSHA)
	}
	return nil
}

func verifyHelmBinary(path, expectedSHA256 string) error {
	_, err := resolveAndVerifyHelmBinary(path, expectedSHA256, os.Geteuid())
	return err
}

func resolveAndVerifyHelmBinary(path, expectedSHA256 string, euid int) (string, error) {
	if err := validateCleanAbsPath("helm binary", path); err != nil {
		return "", err
	}
	if expectedSHA256 != "" && !isLowerHex64(expectedSHA256) {
		return "", errors.New("helm SHA-256 must be 64 lowercase hex characters")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve helm binary %q: %w", path, err)
	}
	if err := validateCleanAbsPath("resolved helm binary", resolved); err != nil {
		return "", err
	}
	fd, err := unix.Open(resolved, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", fmt.Errorf("open helm binary %q: %w", resolved, err)
	}
	if fd < 0 {
		return "", fmt.Errorf("open helm binary %q: invalid file descriptor", resolved)
	}
	f := os.NewFile(uintptr(fd), resolved)
	defer func() { _ = f.Close() }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", fmt.Errorf("fstat helm binary %q: %w", resolved, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", fmt.Errorf("helm binary %q must be a regular file", resolved)
	}
	if st.Mode&0o111 == 0 {
		return "", fmt.Errorf("helm binary %q must be executable", resolved)
	}
	if st.Mode&0o022 != 0 {
		return "", fmt.Errorf("helm binary %q must not be group- or world-writable (mode %04o)", resolved, st.Mode&0o7777)
	}
	if expectedSHA256 != "" {
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return "", fmt.Errorf("hash helm binary %q: %w", resolved, err)
		}
		got := hex.EncodeToString(h.Sum(nil))
		if got != expectedSHA256 {
			return "", fmt.Errorf("helm binary %q SHA-256 mismatch: got %s, want %s", resolved, got, expectedSHA256)
		}
	} else if euid == 0 && st.Uid != 0 {
		return "", fmt.Errorf("helm binary %q is owned by uid %d (not root); pass --helm-sha256 to pin a non-root binary under root", resolved, st.Uid)
	}
	return resolved, nil
}

// Compile-time interface assertions for Phase B and live pf-exec reconciliation adapters.
var (
	_ cni.K8sApplier          = (*k8sLeaseApplier)(nil)
	_ transport.K8sReconciler = (*pfK8sHook)(nil)
	_ distro.ManifestProvider = (*phaseBManifestProvider)(nil)
)

// k8sLeaseApplier adapts berth's pinned stdlib mTLS distro.K8sClient to cni.K8sApplier,
// minting ephemeral <=8h berth-operator credentials on demand over hardened SSH.
type k8sLeaseApplier struct {
	spec        *config.ClusterSpec
	ssh         distro.GuestSSH
	newClient   distro.K8sClientFactory
	waitTimeout time.Duration
	now         func() time.Time

	client       distro.K8sApplier
	caDigest     [32]byte
	certNotAfter time.Time
	hasClient    bool
}

func newK8sLeaseApplier(
	spec *config.ClusterSpec,
	ssh distro.GuestSSH,
	factory distro.K8sClientFactory,
	waitTimeout time.Duration,
) *k8sLeaseApplier {
	if waitTimeout <= 0 {
		waitTimeout = defaultK8sWaitTimeout
	}
	return &k8sLeaseApplier{
		spec:        spec,
		ssh:         ssh,
		newClient:   factory,
		waitTimeout: waitTimeout,
		now:         time.Now,
	}
}

func (a *k8sLeaseApplier) nowTime() time.Time {
	if a != nil && a.now != nil {
		return a.now().UTC()
	}
	return time.Now().UTC()
}

func (a *k8sLeaseApplier) certNeedsRefresh() bool {
	if a.certNotAfter.IsZero() {
		return false
	}
	return !a.nowTime().Add(k8sCertRefreshLeadTime).Before(a.certNotAfter)
}

func (a *k8sLeaseApplier) ensureClient(ctx context.Context, caPEM []byte) (distro.K8sApplier, error) {
	if a == nil || a.spec == nil || a.ssh == nil {
		return nil, errors.New("k8s lease applier is not initialized")
	}
	if len(bytes.TrimSpace(caPEM)) == 0 {
		return nil, errors.New("k8s API CA PEM must not be empty")
	}
	digest := sha256.Sum256(caPEM)
	if a.hasClient && a.caDigest == digest && a.client != nil && !a.certNeedsRefresh() {
		return a.client, nil
	}
	a.close()

	res, err := a.ssh.Run(ctx, nil, "sudo", "-n", distro.KubeconfigScriptPath)
	if err != nil {
		return nil, fmt.Errorf("mint operator kubeconfig: %w", err)
	}
	factory := a.newClient
	if factory == nil {
		factory = func(s *config.ClusterSpec, ca, kc []byte) (distro.K8sApplier, error) {
			return distro.NewK8sClient(s, ca, kc)
		}
	}
	client, err := factory(a.spec, caPEM, res.Stdout)
	if err != nil {
		return nil, fmt.Errorf("build pinned Kubernetes client: %w", err)
	}
	var certNotAfter time.Time
	if provider, ok := client.(interface{ ClientCertNotAfter() time.Time }); ok {
		certNotAfter = provider.ClientCertNotAfter()
	}
	a.client = client
	a.caDigest = digest
	a.certNotAfter = certNotAfter
	a.hasClient = true
	return client, nil
}

func (a *k8sLeaseApplier) close() {
	if a == nil || a.client == nil {
		return
	}
	if closer, ok := a.client.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
	a.client = nil
	a.certNotAfter = time.Time{}
	a.hasClient = false
}

func (a *k8sLeaseApplier) ApplyManifest(ctx context.Context, caPEM, manifestYAML []byte) error {
	client, err := a.ensureClient(ctx, caPEM)
	if err != nil {
		return err
	}
	return client.ApplyManifest(ctx, manifestYAML)
}

func (a *k8sLeaseApplier) PatchConfigMap(ctx context.Context, caPEM []byte, namespace, name string, data map[string]string) error {
	client, err := a.ensureClient(ctx, caPEM)
	if err != nil {
		return err
	}
	return client.PatchConfigMapData(ctx, namespace, name, data)
}

func (a *k8sLeaseApplier) PatchDeploymentAnnotation(ctx context.Context, caPEM []byte, namespace, name, key, value string) error {
	client, err := a.ensureClient(ctx, caPEM)
	if err != nil {
		return err
	}
	return client.PatchDeploymentPodAnnotation(ctx, namespace, name, key, value)
}

func (a *k8sLeaseApplier) WaitDeploymentReady(ctx context.Context, caPEM []byte, namespace, name string) error {
	client, err := a.ensureClient(ctx, caPEM)
	if err != nil {
		return err
	}
	return client.WaitDeploymentReady(ctx, namespace, name, a.waitTimeout)
}

// pfK8sHook bridges PFSupervisor's live ClusterSpec reloads into cni.Reconciler.
type pfK8sHook struct {
	paths       transport.Paths
	runner      transport.CmdRunner
	newClient   distro.K8sClientFactory
	logger      *slog.Logger
	waitTimeout time.Duration
}

func (h *pfK8sHook) ReconcileLease(ctx context.Context, spec *config.ClusterSpec, lease transport.LeaseTuple, caPEM []byte) error {
	if spec == nil {
		return errors.New("cluster spec must not be nil")
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return fmt.Errorf("resolve guest VPN IP: %w", err)
	}
	sshClient, err := transport.NewSSHClient(h.paths, guestVPN, h.runner)
	if err != nil {
		return fmt.Errorf("build guest SSH client: %w", err)
	}
	prober, err := cni.NewSSHDNSProber(sshClient)
	if err != nil {
		return err
	}
	applier := newK8sLeaseApplier(spec, sshClient, h.newClient, h.waitTimeout)
	defer applier.close()

	rec, err := cni.NewReconciler(applier, prober, h.logger)
	if err != nil {
		return err
	}
	return rec.ReconcileLease(ctx, spec, lease, caPEM)
}

type ciliumTemplateFunc func(ctx context.Context, ciliumVersion string, valuesYAML []byte) ([]byte, error)

type phaseBManifestProvider struct {
	runner         transport.CmdRunner
	helmBin        string
	helmSHA256     string
	ciliumChartRef string
	verifyHelm     func(path, expectedSHA256 string) (string, error)
	renderCilium   ciliumTemplateFunc
}

func newPhaseBManifestProvider(runner transport.CmdRunner, helmBin, helmSHA256 string) *phaseBManifestProvider {
	if helmBin == "" {
		helmBin = defaultHelmBin
	}
	return &phaseBManifestProvider{
		runner:         runner,
		helmBin:        helmBin,
		helmSHA256:     helmSHA256,
		ciliumChartRef: defaultCiliumChartRef,
		verifyHelm: func(p, sha string) (string, error) {
			return resolveAndVerifyHelmBinary(p, sha, os.Geteuid())
		},
	}
}

func (p *phaseBManifestProvider) RenderCilium(ctx context.Context, spec *config.ClusterSpec) ([]byte, error) {
	valuesYAML, err := cni.RenderCiliumValues(spec)
	if err != nil {
		return nil, err
	}
	if p.renderCilium != nil {
		return p.renderCilium(ctx, spec.Kubernetes.Versions.Cilium, valuesYAML)
	}
	return p.runHelmTemplate(ctx, spec.Kubernetes.Versions.Cilium, spec.Kubernetes.Versions.K3s, valuesYAML)
}

func extractKubeSemver(k3sVersion string) (string, error) {
	s := strings.TrimSpace(k3sVersion)
	s = strings.TrimPrefix(s, "v")
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		s = s[:plus]
	}
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("invalid k3s version %q for helm --kube-version", k3sVersion)
	}
	return s, nil
}

func (p *phaseBManifestProvider) runHelmTemplate(ctx context.Context, ciliumVersion, k3sVersion string, valuesYAML []byte) ([]byte, error) {
	runner := p.runner
	if runner == nil {
		runner = transport.OSCmdRunner{}
	}
	helmBin := p.helmBin
	if helmBin == "" {
		helmBin = defaultHelmBin
	}
	if err := validateCleanAbsPath("helm binary", helmBin); err != nil {
		return nil, err
	}
	verifyFn := p.verifyHelm
	if verifyFn == nil {
		verifyFn = func(path, sha string) (string, error) {
			return resolveAndVerifyHelmBinary(path, sha, os.Geteuid())
		}
	}
	resolvedHelm, err := verifyFn(helmBin, p.helmSHA256)
	if err != nil {
		return nil, err
	}
	kubeVer, err := extractKubeSemver(k3sVersion)
	if err != nil {
		return nil, err
	}
	chartRef := p.ciliumChartRef
	if chartRef == "" {
		chartRef = defaultCiliumChartRef
	}
	ver := strings.TrimPrefix(strings.TrimSpace(ciliumVersion), "v")
	res, err := runner.Run(ctx, transport.CmdSpec{
		Name: resolvedHelm,
		Args: []string{
			"template", "cilium", chartRef,
			"--version", ver,
			"--kube-version", kubeVer,
			"--namespace", cni.KubeSystemNamespace,
			"--values", "-",
		},
		Stdin:          bytes.NewReader(valuesYAML),
		MaxOutputBytes: maxHelmManifestBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("render Cilium Helm chart %s (%s): %w", chartRef, ver, err)
	}
	if len(bytes.TrimSpace(res.Stdout)) == 0 {
		return nil, errors.New("helm template produced empty Cilium manifest output")
	}
	return res.Stdout, nil
}

func (p *phaseBManifestProvider) RenderPolicies(_ context.Context, spec *config.ClusterSpec, lease transport.LeaseTuple) ([]byte, error) {
	return cni.RenderAllPolicies(spec, lease)
}

func (p *phaseBManifestProvider) RenderAdmission(_ context.Context, spec *config.ClusterSpec) ([]byte, error) {
	expYAML, err := security.RenderServiceExposureVAP(spec)
	if err != nil {
		return nil, err
	}
	lockYAML, err := security.RenderPolicyLockVAP(spec)
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimSpace(expYAML) + "\n---\n" + strings.TrimSpace(lockYAML) + "\n"), nil
}

func runPhaseBBootstrap(
	ctx context.Context,
	tPaths transport.Paths,
	cmdRunner transport.CmdRunner,
	logger *slog.Logger,
	spec *config.ClusterSpec,
	k3sBin, k3sSHA256, helmBin, helmSHA256 string,
) error {
	lease, err := waitLiveLeaseTuple(ctx, tPaths, cmdRunner, spec, defaultLeaseWaitTimeout, defaultLeasePollPeriod)
	if err != nil {
		return fmt.Errorf("resolve live vmnet lease for Phase B: %w", err)
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return err
	}
	sshClient, err := transport.NewSSHClient(tPaths, guestVPN, cmdRunner)
	if err != nil {
		return fmt.Errorf("build guest SSH client for Phase B: %w", err)
	}
	ops := transport.NewController(tPaths, cmdRunner, logger)
	provider := newPhaseBManifestProvider(cmdRunner, helmBin, helmSHA256)
	return distro.BootstrapPhaseB(ctx, spec, distro.PhaseBOptions{
		K3sBinaryPath:   k3sBin,
		K3sBinarySHA256: k3sSHA256,
		K8sAPICAPath:    tPaths.K8sAPICA,
		Lease:           lease,
	}, distro.PhaseBDeps{
		SSH:       sshClient,
		Ops:       ops,
		Manifests: provider,
		Logger:    logger,
	})
}

func waitLiveLeaseTuple(
	ctx context.Context,
	tPaths transport.Paths,
	runner transport.CmdRunner,
	spec *config.ClusterSpec,
	timeout, pollInterval time.Duration,
) (transport.LeaseTuple, error) {
	if timeout <= 0 {
		timeout = defaultLeaseWaitTimeout
	}
	if pollInterval <= 0 {
		pollInterval = defaultLeasePollPeriod
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var lastErr error
	for {
		lease, err := lookupLiveLeaseTuple(waitCtx, tPaths, runner, spec)
		if err == nil && lease.IsComplete() {
			return lease, nil
		}
		lastErr = err
		timer := time.NewTimer(pollInterval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			if lastErr != nil {
				return transport.LeaseTuple{}, fmt.Errorf("timed out waiting for vmnet lease: %w (last error: %w)", waitCtx.Err(), lastErr)
			}
			return transport.LeaseTuple{}, fmt.Errorf("timed out waiting for vmnet lease: %w", waitCtx.Err())
		case <-timer.C:
		}
	}
}

func lookupLiveLeaseTuple(
	ctx context.Context,
	tPaths transport.Paths,
	runner transport.CmdRunner,
	spec *config.ClusterSpec,
) (transport.LeaseTuple, error) {
	bridge, err := transport.InspectBridge100(ctx, runner, tPaths.IfconfigBin)
	if err != nil {
		return transport.LeaseTuple{}, err
	}
	leaseData, err := readRegularNoFollowWithLimit(tPaths.DHCPDLeases, maxLeaseFileBytes)
	if err != nil {
		return transport.LeaseTuple{}, fmt.Errorf("read %q: %w", tPaths.DHCPDLeases, err)
	}
	leases, err := transport.ParseDHCPDLeases(bytes.NewReader(leaseData))
	if err != nil {
		return transport.LeaseTuple{}, err
	}
	vmLease, found, err := transport.ResolveVMLease(leases, spec.VM.MACAddress, bridge.Subnet)
	if err != nil {
		return transport.LeaseTuple{}, err
	}
	if !found {
		return transport.LeaseTuple{}, errors.New("no matching VM DHCP lease in live bridge100 subnet yet")
	}
	return transport.LeaseTuple{
		BridgeSubnet: bridge.Subnet,
		VMNetGateway: bridge.Gateway,
		VMIP:         vmLease.IP,
	}, nil
}
