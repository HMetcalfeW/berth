package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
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

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/transport"
	"berth.io/berth/internal/verify"
	"berth.io/berth/internal/vm"
)

const sshKeygenBin = "/usr/bin/ssh-keygen"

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
		newVerifier: func() verifyService {
			return verify.NewVerifier(vmPaths, transportPaths, cmdRunner, logger)
		},
		newVMSup: func(spec *config.ClusterSpec, sigCh <-chan os.Signal) (daemonRunner, error) {
			return buildVMSupervisor(vmPaths, spec, sigCh, lookupID, pfReady, logger)
		},
		newPFSup: func(tick time.Duration) daemonRunner {
			// WP1.1 passes nil K8sHook; PFSupervisor treats absent k8s-api-ca.pem as a benign wait.
			sup := transport.NewPFSupervisor(transportPaths, cmdRunner, logger, nil)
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
		notifyContext: signal.NotifyContext,
		signalChannel: defaultSignalChannel,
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
	const maxKeyBytes = 64 * 1024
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
	data, err := io.ReadAll(io.LimitReader(f, maxKeyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxKeyBytes {
		return nil, fmt.Errorf("%q exceeds %d bytes", path, maxKeyBytes)
	}
	return data, nil
}
