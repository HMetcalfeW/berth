package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/transport"
	"berth.io/berth/internal/verify"
	"berth.io/berth/internal/vm"
)

type stubVMService struct {
	upCalled      bool
	upSpec        *config.ClusterSpec
	upOpts        vm.UpPhaseAOptions
	upErr         error
	stopCalled    bool
	stopOpts      vm.StopOptions
	stopErr       error
	startCalled   bool
	startErr      error
	destroyCalled bool
	destroyOpts   vm.DestroyOptions
	destroyErr    error

	closeIngress      vm.CloseIngressFunc
	reconcileClosedPF vm.ReconcileClosedPFFunc
	pfReady           vm.PFReadyFunc
}

func (s *stubVMService) UpPhaseA(ctx context.Context, spec *config.ClusterSpec, opts vm.UpPhaseAOptions) error {
	s.upCalled = true
	s.upSpec = spec
	s.upOpts = opts
	if s.upErr != nil {
		return s.upErr
	}
	if opts.OnPhaseAVerified != nil {
		return opts.OnPhaseAVerified(ctx)
	}
	return nil
}

func (s *stubVMService) Stop(_ context.Context, opts vm.StopOptions) error {
	s.stopCalled = true
	s.stopOpts = opts
	return s.stopErr
}

func (s *stubVMService) Start(_ context.Context) error {
	s.startCalled = true
	return s.startErr
}

func (s *stubVMService) Destroy(_ context.Context, opts vm.DestroyOptions) error {
	s.destroyCalled = true
	s.destroyOpts = opts
	return s.destroyErr
}

type stubTransportService struct {
	specSyncPath     string
	specSyncErr      error
	ingressOpenHit   bool
	ingressOpenErr   error
	ingressCloseHit  bool
	ingressCloseErr  error
	maintOpenMode    string
	maintOpenTTL     int
	maintOpenErr     error
	maintCloseHit    bool
	maintCloseErr    error
	imageImportTar   string
	imageImportTag   string
	imageImportErr   error
	imagePrePullRef  string
	imagePrePullErr  error
	imageRetagTag    string
	imageRetagDigest string
	imageRetagErr    error
	imageReclaimHit  bool
	imageReclaimErr  error
}

func (s *stubTransportService) SpecSync(_ context.Context, specPath string) error {
	s.specSyncPath = specPath
	return s.specSyncErr
}

func (s *stubTransportService) IngressOpen(_ context.Context) error {
	s.ingressOpenHit = true
	return s.ingressOpenErr
}

func (s *stubTransportService) IngressClose(_ context.Context) error {
	s.ingressCloseHit = true
	return s.ingressCloseErr
}

func (s *stubTransportService) MaintOpen(_ context.Context, mode string, ttlSeconds int) error {
	s.maintOpenMode = mode
	s.maintOpenTTL = ttlSeconds
	return s.maintOpenErr
}

func (s *stubTransportService) MaintClose(_ context.Context) error {
	s.maintCloseHit = true
	return s.maintCloseErr
}

func (s *stubTransportService) ImageImport(_ context.Context, tarballPath, tag string) error {
	s.imageImportTar = tarballPath
	s.imageImportTag = tag
	return s.imageImportErr
}

func (s *stubTransportService) ImagePrePull(_ context.Context, digestRef string) error {
	s.imagePrePullRef = digestRef
	return s.imagePrePullErr
}

func (s *stubTransportService) ImageRetag(_ context.Context, tag, digest string) error {
	s.imageRetagTag = tag
	s.imageRetagDigest = digest
	return s.imageRetagErr
}

func (s *stubTransportService) ImageReclaim(_ context.Context) error {
	s.imageReclaimHit = true
	return s.imageReclaimErr
}

type stubVerifyService struct {
	suite  string
	report *verify.Report
	err    error
}

func (s *stubVerifyService) Run(_ context.Context, suite string) (*verify.Report, error) {
	s.suite = suite
	return s.report, s.err
}

type stubDaemon struct {
	called bool
	err    error
}

func (s *stubDaemon) Run(_ context.Context) error {
	s.called = true
	return s.err
}

type cliHarness struct {
	vmSvc         *stubVMService
	trSvc         *stubTransportService
	verifySvc     *stubVerifyService
	vmSup         *stubDaemon
	pfSup         *stubDaemon
	wgSup         *stubDaemon
	vmSupErr      error
	pfSupTick     time.Duration
	ensureKeysErr error
	commitKeysHit bool
	commitKeysErr error
	phaseBCalled  bool
	phaseBK3sBin  string
	phaseBK3sSHA  string
	phaseBHelmBin string
	phaseBHelmSHA string
	phaseBErr     error
	verifyK3sErr  error
	verifyHelmErr error
	verifyPKIDir  string
	reconcileHit  bool
	pfReadyStrict *bool
	specPath      string
	validImageSHA string
	deps          deps
}

func testWGKey(t *testing.T, seed byte) string {
	t.Helper()
	var raw [32]byte
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(raw[:])
}

func newCLIHarness(t *testing.T) *cliHarness {
	t.Helper()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	require.NoError(t, os.MkdirAll(stateDir, 0o710))

	spec := config.DefaultSpec()
	specJSON, err := spec.MarshalCanonicalJSON()
	require.NoError(t, err)
	specPath := filepath.Join(stateDir, "cluster-spec.json")
	require.NoError(t, os.WriteFile(specPath, specJSON, 0o600))

	vmPaths := vm.DefaultHostPaths()
	vmPaths.StateDir = stateDir

	h := &cliHarness{
		vmSvc:         &stubVMService{},
		trSvc:         &stubTransportService{},
		verifySvc:     &stubVerifyService{},
		vmSup:         &stubDaemon{},
		pfSup:         &stubDaemon{},
		wgSup:         &stubDaemon{},
		specPath:      specPath,
		validImageSHA: strings.Repeat("a", 64),
	}
	h.deps = deps{
		vmPaths: vmPaths,
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		newVM: func(closeIngress vm.CloseIngressFunc, reconcileClosedPF vm.ReconcileClosedPFFunc, pfReady vm.PFReadyFunc) vmService {
			h.vmSvc.closeIngress = closeIngress
			h.vmSvc.reconcileClosedPF = reconcileClosedPF
			h.vmSvc.pfReady = pfReady
			return h.vmSvc
		},
		newTransport: func() transportService { return h.trSvc },
		newVerifier: func(pkiDir string) verifyService {
			h.verifyPKIDir = pkiDir
			return h.verifySvc
		},
		newVMSup: func(_ *config.ClusterSpec, _ <-chan os.Signal) (daemonRunner, error) {
			if h.vmSupErr != nil {
				return nil, h.vmSupErr
			}
			return h.vmSup, nil
		},
		newPFSup: func(tick time.Duration) daemonRunner {
			h.pfSupTick = tick
			return h.pfSup
		},
		newWGSup: func() daemonRunner { return h.wgSup },
		ensureKeys: func(_ context.Context) (phaseAKeyMaterial, error) {
			if h.ensureKeysErr != nil {
				return phaseAKeyMaterial{}, h.ensureKeysErr
			}
			return phaseAKeyMaterial{
				OperatorSSHPubKey:   "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestOpKey berth-op",
				GuestSSHHostPrivKey: "-----BEGIN OPENSSH PRIVATE KEY-----\ndummy\n-----END OPENSSH PRIVATE KEY-----\n",
				GuestSSHHostPubKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestGuestKey berth-guest",
				HostWGPublicKey:     testWGKey(t, 11),
				GuestWGPrivateKey:   testWGKey(t, 22),
				GuestWGPublicKey:    testWGKey(t, 33),
			}, nil
		},
		commitGuestKeys: func(_ *config.ClusterSpec, _ phaseAKeyMaterial) error {
			h.commitKeysHit = true
			return h.commitKeysErr
		},
		verifyK3sBin: func(_, _ string) error {
			return h.verifyK3sErr
		},
		verifyHelmBin: func(_, _ string) error {
			return h.verifyHelmErr
		},
		runPhaseB: func(_ context.Context, _ *config.ClusterSpec, k3sBin, k3sSHA, helmBin, helmSHA string) error {
			h.phaseBCalled = true
			h.phaseBK3sBin = k3sBin
			h.phaseBK3sSHA = k3sSHA
			h.phaseBHelmBin = helmBin
			h.phaseBHelmSHA = helmSHA
			return h.phaseBErr
		},
		reconcileClosedPF: func(_ context.Context) error {
			h.reconcileHit = true
			return nil
		},
		pfReady: func(_ context.Context, strictPreLease bool) error {
			h.pfReadyStrict = &strictPreLease
			return nil
		},
		notifyContext: func(parent context.Context, _ ...os.Signal) (context.Context, context.CancelFunc) {
			return context.WithCancel(parent)
		},
		signalChannel: func() (<-chan os.Signal, func()) {
			return make(chan os.Signal, 1), func() {}
		},
	}
	return h
}

func TestCLIVersionHelpAndUnknown(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantOutSub string
		wantErrSub string
	}{
		{name: "no args prints usage", args: nil, wantCode: 1, wantErrSub: "Usage:"},
		{name: "help command", args: []string{"help"}, wantCode: 0, wantOutSub: "Commands:"},
		{name: "--help flag", args: []string{"--help"}, wantCode: 0, wantOutSub: "Commands:"},
		{name: "-h flag", args: []string{"-h"}, wantCode: 0, wantOutSub: "Commands:"},
		{name: "version command", args: []string{"version"}, wantCode: 0, wantOutSub: "berth "},
		{name: "version rejects extra args", args: []string{"version", "extra"}, wantCode: 1, wantErrSub: "no arguments"},
		{name: "unknown command", args: []string{"bogus"}, wantCode: 1, wantErrSub: `unknown command "bogus"`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newCLIHarness(t)
			var out, errBuf bytes.Buffer
			code := run(context.Background(), tc.args, &out, &errBuf, h.deps)
			assert.Equal(t, tc.wantCode, code)
			if tc.wantOutSub != "" {
				assert.Contains(t, out.String(), tc.wantOutSub)
			}
			if tc.wantErrSub != "" {
				assert.Contains(t, errBuf.String(), tc.wantErrSub)
			}
		})
	}
}

func TestCLIUp(t *testing.T) {
	t.Run("wires RenderGuestBundle into valid Phase A cloud-config and UpPhaseA", func(t *testing.T) {
		h := newCLIHarness(t)
		var out, errBuf bytes.Buffer
		args := []string{
			"up",
			"--spec", h.specPath,
			"--image", "/tmp/ubuntu.raw",
			"--image-sha256", h.validImageSHA,
			"--phase-a-timeout", "10m",
			"--skip-user-provision",
		}
		code := run(context.Background(), args, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		require.True(t, h.vmSvc.upCalled)
		require.NotNil(t, h.vmSvc.upOpts.OnPhaseAVerified)
		assert.True(t, h.commitKeysHit)
		assert.Equal(t, "/tmp/ubuntu.raw", h.vmSvc.upOpts.SourceRawImagePath)
		assert.Equal(t, h.validImageSHA, h.vmSvc.upOpts.ImageSHA256)
		assert.Equal(t, 10*time.Minute, h.vmSvc.upOpts.Timeout)
		assert.True(t, h.vmSvc.upOpts.SkipUserProvision)
		assert.NotEmpty(t, h.vmSvc.upOpts.PhaseAInputs.GuestWireGuardConfig)
		assert.NotEmpty(t, h.vmSvc.upOpts.PhaseAInputs.ExtraFiles)
		assert.NotEmpty(t, h.vmSvc.upOpts.PhaseAInputs.PostCommands)
		for _, f := range h.vmSvc.upOpts.PhaseAInputs.ExtraFiles {
			assert.NotEqual(t, "/etc/ssh/sshd_config.d/90-berth.conf", f.Path)
			assert.NotEqual(t, "/etc/systemd/system/ssh.service.d/10-berth-wg.conf", f.Path)
		}
		require.NotNil(t, h.vmSvc.pfReady)
		require.NoError(t, h.vmSvc.pfReady(context.Background(), true))
		require.NotNil(t, h.pfReadyStrict)
		assert.True(t, *h.pfReadyStrict)

		// Verify rendered transport bundle collides with zero reserved Phase A cloud-init paths.
		userData, err := vm.RenderPhaseAUserData(h.vmSvc.upSpec, h.vmSvc.upOpts.PhaseAInputs)
		require.NoError(t, err)
		assert.Contains(t, userData, "/etc/nftables.conf")
		assert.Contains(t, userData, "/etc/wireguard/wg0.conf")
		assert.Contains(t, userData, "/usr/local/libexec/berth-maint")
	})

	t.Run("tarball mode passes tarball path", func(t *testing.T) {
		h := newCLIHarness(t)
		var out, errBuf bytes.Buffer
		args := []string{"up", "--spec", h.specPath, "--tarball", "/tmp/ubuntu.tar.gz", "--image-sha256", h.validImageSHA}
		code := run(context.Background(), args, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code)
		assert.Equal(t, "/tmp/ubuntu.tar.gz", h.vmSvc.upOpts.TarballPath)
		assert.Equal(t, h.validImageSHA, h.vmSvc.upOpts.ImageSHA256)
	})

	t.Run("failed UpPhaseA leaves pre-existing wg-guest.pub and guest_known_hosts untouched", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		require.NoError(t, os.MkdirAll(stateDir, 0o710))
		spec := config.DefaultSpec()
		specJSON, err := spec.MarshalCanonicalJSON()
		require.NoError(t, err)
		specPath := filepath.Join(stateDir, "cluster-spec.json")
		require.NoError(t, os.WriteFile(specPath, specJSON, 0o600))

		vmPaths := vm.DefaultHostPaths()
		vmPaths.StateDir = stateDir
		tPaths := transport.DefaultPaths()
		tPaths.StateDir = stateDir
		tPaths.HostWGPrivateKey = filepath.Join(stateDir, "wg-host.key")
		tPaths.HostWGPublicKey = filepath.Join(stateDir, "wg-host.pub")
		tPaths.GuestWGPublicKey = filepath.Join(stateDir, "wg-guest.pub")

		origGuestPub := testWGKey(t, 88) + "\n"
		origKnownHosts := "10.99.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOriginalHostKey\n"
		require.NoError(t, os.WriteFile(tPaths.GuestWGPublicKey, []byte(origGuestPub), 0o600))
		require.NoError(t, os.WriteFile(vmPaths.GuestKnownHostsPath(), []byte(origKnownHosts), 0o600))

		runner := mockRunnerFunc(func(spec transport.CmdSpec) (transport.CmdResult, error) {
			var target string
			for i := 0; i+1 < len(spec.Args); i++ {
				if spec.Args[i] == "-f" {
					target = spec.Args[i+1]
				}
			}
			require.NotEmpty(t, target)
			require.NoError(t, os.WriteFile(target, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nnew\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600))
			require.NoError(t, os.WriteFile(target+".pub", []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINewGuestKey new\n"), 0o600))
			return transport.CmdResult{}, nil
		})

		d := defaultDepsWith(vmPaths, tPaths, runner, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		vmSvc := &stubVMService{upErr: errors.New("phase A failed")}
		d.newVM = func(_ vm.CloseIngressFunc, _ vm.ReconcileClosedPFFunc, _ vm.PFReadyFunc) vmService {
			return vmSvc
		}

		var out, errBuf bytes.Buffer
		args := []string{"up", "--spec", specPath, "--image", "/tmp/ubuntu.raw", "--image-sha256", strings.Repeat("c", 64)}
		code := run(context.Background(), args, &out, &errBuf, d)
		assert.Equal(t, 1, code)
		assert.Contains(t, errBuf.String(), "phase A failed")

		gotPub, err := os.ReadFile(tPaths.GuestWGPublicKey)
		require.NoError(t, err)
		assert.Equal(t, origGuestPub, string(gotPub))
		gotKH, err := os.ReadFile(vmPaths.GuestKnownHostsPath())
		require.NoError(t, err)
		assert.Equal(t, origKnownHosts, string(gotKH))
		_, err = os.Lstat(filepath.Join(stateDir, "wg-guest.key"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	sha := strings.Repeat("a", 64)
	negTests := []struct {
		name       string
		args       []string
		setup      func(h *cliHarness)
		wantErrSub string
	}{
		{name: "missing spec", args: []string{"up", "--image", "/tmp/a.raw", "--image-sha256", sha}, wantErrSub: "--spec"},
		{name: "missing image and tarball", args: []string{"up", "--spec", "/tmp/s.yaml", "--image-sha256", sha}, wantErrSub: "exactly one"},
		{name: "both image and tarball", args: []string{"up", "--spec", "/tmp/s.yaml", "--image", "/a", "--tarball", "/b", "--image-sha256", sha}, wantErrSub: "exactly one"},
		{name: "missing image-sha256", args: []string{"up", "--spec", "/tmp/s.yaml", "--image", "/a"}, wantErrSub: "--image-sha256"},
		{name: "negative timeout", args: []string{"up", "--spec", "/tmp/s.yaml", "--image", "/a", "--image-sha256", sha, "--phase-a-timeout", "-1s"}, wantErrSub: "negative"},
		{name: "unexpected positional", args: []string{"up", "--spec", "/tmp/s.yaml", "--image", "/a", "--image-sha256", sha, "extra"}, wantErrSub: "unexpected positional"},
		{name: "missing spec file", args: []string{"up", "--spec", "/nonexistent/spec.yaml", "--image", "/a", "--image-sha256", sha}, wantErrSub: "load cluster spec"},
		{
			name:       "key provisioning error",
			args:       []string{"up", "--spec", "USE_HARNESS", "--image", "/a", "--image-sha256", sha},
			setup:      func(h *cliHarness) { h.ensureKeysErr = errors.New("keygen failed") },
			wantErrSub: "keygen failed",
		},
		{
			name:       "UpPhaseA error skips commitGuestKeys",
			args:       []string{"up", "--spec", "USE_HARNESS", "--image", "/a", "--image-sha256", sha},
			setup:      func(h *cliHarness) { h.vmSvc.upErr = errors.New("phase A failed") },
			wantErrSub: "phase A failed",
		},
		{
			name:       "commitGuestKeys error reported",
			args:       []string{"up", "--spec", "USE_HARNESS", "--image", "/a", "--image-sha256", sha},
			setup:      func(h *cliHarness) { h.commitKeysErr = errors.New("commit failed") },
			wantErrSub: "commit failed",
		},
	}

	for _, tc := range negTests {
		t.Run(tc.name, func(t *testing.T) {
			h := newCLIHarness(t)
			if tc.setup != nil {
				tc.setup(h)
			}
			args := append([]string(nil), tc.args...)
			for i, a := range args {
				if a == "USE_HARNESS" {
					args[i] = h.specPath
				}
			}
			var out, errBuf bytes.Buffer
			code := run(context.Background(), args, &out, &errBuf, h.deps)
			assert.Equal(t, 1, code)
			assert.Contains(t, errBuf.String(), tc.wantErrSub)
			if h.vmSvc.upErr != nil {
				assert.False(t, h.commitKeysHit)
			}
		})
	}
}

func TestCLIDaemonExecCommands(t *testing.T) {
	t.Run("vm-exec loads persisted spec and runs supervisor", func(t *testing.T) {
		h := newCLIHarness(t)
		var out, errBuf bytes.Buffer
		code := run(context.Background(), []string{"vm-exec"}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code)
		assert.True(t, h.vmSup.called)
	})

	t.Run("vm-exec rejects extra args and errors", func(t *testing.T) {
		h := newCLIHarness(t)
		var out, errBuf bytes.Buffer
		assert.Equal(t, 1, run(context.Background(), []string{"vm-exec", "extra"}, &out, &errBuf, h.deps))
		assert.Contains(t, errBuf.String(), "no arguments")

		errBuf.Reset()
		h.vmSupErr = errors.New("lookup _berth failed")
		assert.Equal(t, 1, run(context.Background(), []string{"vm-exec"}, &out, &errBuf, h.deps))
		assert.Contains(t, errBuf.String(), "lookup _berth failed")

		errBuf.Reset()
		h.vmSupErr = nil
		require.NoError(t, os.Chmod(h.specPath, 0o644)) //nolint:gosec // test verifies LoadPersisted rejects permissive mode
		assert.Equal(t, 1, run(context.Background(), []string{"vm-exec"}, &out, &errBuf, h.deps))
		assert.Contains(t, errBuf.String(), "permissive mode")

		errBuf.Reset()
		require.NoError(t, os.Remove(h.specPath))
		assert.Equal(t, 1, run(context.Background(), []string{"vm-exec"}, &out, &errBuf, h.deps))
		assert.Contains(t, errBuf.String(), "load persisted cluster spec")
	})

	t.Run("pf-exec passes tick and rejects invalid flags", func(t *testing.T) {
		h := newCLIHarness(t)
		var out, errBuf bytes.Buffer
		assert.Equal(t, 0, run(context.Background(), []string{"pf-exec", "--tick", "15s"}, &out, &errBuf, h.deps))
		assert.True(t, h.pfSup.called)
		assert.Equal(t, 15*time.Second, h.pfSupTick)

		errBuf.Reset()
		assert.Equal(t, 1, run(context.Background(), []string{"pf-exec", "--tick", "-5s"}, &out, &errBuf, h.deps))
		assert.Contains(t, errBuf.String(), "negative")

		errBuf.Reset()
		assert.Equal(t, 1, run(context.Background(), []string{"pf-exec", "extra"}, &out, &errBuf, h.deps))
		assert.Contains(t, errBuf.String(), "unexpected positional")
	})

	t.Run("wg-exec runs supervisor and rejects args", func(t *testing.T) {
		h := newCLIHarness(t)
		var out, errBuf bytes.Buffer
		assert.Equal(t, 0, run(context.Background(), []string{"wg-exec"}, &out, &errBuf, h.deps))
		assert.True(t, h.wgSup.called)

		errBuf.Reset()
		assert.Equal(t, 1, run(context.Background(), []string{"wg-exec", "--bad"}, &out, &errBuf, h.deps))
		assert.Contains(t, errBuf.String(), "no arguments")
	})
}

func TestCLIStopStartDestroy(t *testing.T) {
	t.Run("stop passes timeout and validates flags", func(t *testing.T) {
		h := newCLIHarness(t)
		var out, errBuf bytes.Buffer
		assert.Equal(t, 0, run(context.Background(), []string{"stop", "--timeout", "45s"}, &out, &errBuf, h.deps))
		assert.True(t, h.vmSvc.stopCalled)
		assert.Equal(t, 45*time.Second, h.vmSvc.stopOpts.Timeout)

		errBuf.Reset()
		assert.Equal(t, 1, run(context.Background(), []string{"stop", "--timeout", "-1s"}, &out, &errBuf, h.deps))
		assert.Contains(t, errBuf.String(), "negative")

		errBuf.Reset()
		assert.Equal(t, 1, run(context.Background(), []string{"stop", "extra"}, &out, &errBuf, h.deps))
		assert.Contains(t, errBuf.String(), "unexpected positional")
	})

	t.Run("start dispatches and rejects args", func(t *testing.T) {
		h := newCLIHarness(t)
		var out, errBuf bytes.Buffer
		assert.Equal(t, 0, run(context.Background(), []string{"start"}, &out, &errBuf, h.deps))
		assert.True(t, h.vmSvc.startCalled)

		errBuf.Reset()
		assert.Equal(t, 1, run(context.Background(), []string{"start", "extra"}, &out, &errBuf, h.deps))
		assert.Contains(t, errBuf.String(), "no arguments")
	})

	t.Run("destroy wires CloseIngress and ReconcileClosedPF callbacks", func(t *testing.T) {
		h := newCLIHarness(t)
		var out, errBuf bytes.Buffer
		code := run(context.Background(), []string{
			"destroy", "--force", "--quarantine-dir", "/var/db/berth/q", "--timeout", "30s",
		}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code)
		assert.True(t, h.vmSvc.destroyCalled)
		assert.True(t, h.vmSvc.destroyOpts.Force)
		assert.Equal(t, "/var/db/berth/q", h.vmSvc.destroyOpts.QuarantineDir)
		assert.Equal(t, 30*time.Second, h.vmSvc.destroyOpts.StopTimeout)

		require.NotNil(t, h.vmSvc.closeIngress)
		require.NoError(t, h.vmSvc.closeIngress(context.Background()))
		assert.True(t, h.trSvc.ingressCloseHit)

		require.NotNil(t, h.vmSvc.reconcileClosedPF)
		require.NoError(t, h.vmSvc.reconcileClosedPF(context.Background()))
		assert.True(t, h.reconcileHit)

		errBuf.Reset()
		assert.Equal(t, 1, run(context.Background(), []string{"destroy", "--timeout", "-1s"}, &out, &errBuf, h.deps))
		assert.Contains(t, errBuf.String(), "negative")

		errBuf.Reset()
		assert.Equal(t, 1, run(context.Background(), []string{"destroy", "extra"}, &out, &errBuf, h.deps))
		assert.Contains(t, errBuf.String(), "unexpected positional")
	})
}

func TestCLISpecIngressMaintImage(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantErrSub string
		verify     func(t *testing.T, h *cliHarness)
	}{
		{
			name:     "spec sync success",
			args:     []string{"spec", "sync", "/etc/berth/cluster.yaml"},
			wantCode: 0,
			verify: func(t *testing.T, h *cliHarness) {
				t.Helper()
				assert.Equal(t, "/etc/berth/cluster.yaml", h.trSvc.specSyncPath)
			},
		},
		{name: "spec missing subcommand", args: []string{"spec"}, wantCode: 1, wantErrSub: "requires subcommand"},
		{name: "spec unknown subcommand", args: []string{"spec", "show"}, wantCode: 1, wantErrSub: "unknown spec subcommand"},
		{name: "spec sync missing path", args: []string{"spec", "sync"}, wantCode: 1, wantErrSub: "exactly one argument"},
		{name: "spec sync extra arg", args: []string{"spec", "sync", "a", "b"}, wantCode: 1, wantErrSub: "exactly one argument"},

		{
			name:     "ingress open zero-arg success",
			args:     []string{"ingress", "open"},
			wantCode: 0,
			verify: func(t *testing.T, h *cliHarness) {
				t.Helper()
				assert.True(t, h.trSvc.ingressOpenHit)
			},
		},
		{
			name:     "ingress close zero-arg success",
			args:     []string{"ingress", "close"},
			wantCode: 0,
			verify: func(t *testing.T, h *cliHarness) {
				t.Helper()
				assert.True(t, h.trSvc.ingressCloseHit)
			},
		},
		{name: "ingress open rejects extra arg", args: []string{"ingress", "open", "extra"}, wantCode: 1, wantErrSub: "no arguments or flags"},
		{name: "ingress open rejects flags", args: []string{"ingress", "open", "--help"}, wantCode: 1, wantErrSub: "no arguments or flags"},
		{name: "ingress close rejects extra arg", args: []string{"ingress", "close", "extra"}, wantCode: 1, wantErrSub: "no arguments or flags"},
		{name: "ingress close rejects flags", args: []string{"ingress", "close", "--force"}, wantCode: 1, wantErrSub: "no arguments or flags"},
		{name: "ingress missing subcommand", args: []string{"ingress"}, wantCode: 1, wantErrSub: "requires subcommand"},
		{name: "ingress unknown subcommand", args: []string{"ingress", "status"}, wantCode: 1, wantErrSub: "unknown ingress subcommand"},

		{
			name:     "maint open pull with ttl",
			args:     []string{"maint", "open", "--mode", "pull", "--ttl", "600"},
			wantCode: 0,
			verify: func(t *testing.T, h *cliHarness) {
				t.Helper()
				assert.Equal(t, "pull", h.trSvc.maintOpenMode)
				assert.Equal(t, 600, h.trSvc.maintOpenTTL)
			},
		},
		{
			name:     "maint open apt default ttl",
			args:     []string{"maint", "open", "--mode", "apt"},
			wantCode: 0,
			verify: func(t *testing.T, h *cliHarness) {
				t.Helper()
				assert.Equal(t, "apt", h.trSvc.maintOpenMode)
				assert.Equal(t, 0, h.trSvc.maintOpenTTL)
			},
		},
		{
			name:     "maint close success",
			args:     []string{"maint", "close"},
			wantCode: 0,
			verify: func(t *testing.T, h *cliHarness) {
				t.Helper()
				assert.True(t, h.trSvc.maintCloseHit)
			},
		},
		{name: "maint missing subcommand", args: []string{"maint"}, wantCode: 1, wantErrSub: "requires subcommand"},
		{name: "maint unknown subcommand", args: []string{"maint", "status"}, wantCode: 1, wantErrSub: "unknown maint subcommand"},
		{name: "maint open missing mode", args: []string{"maint", "open"}, wantCode: 1, wantErrSub: "--mode"},
		{name: "maint open negative ttl", args: []string{"maint", "open", "--mode", "pull", "--ttl", "-5"}, wantCode: 1, wantErrSub: "negative"},
		{name: "maint open trailing arg", args: []string{"maint", "open", "--mode", "pull", "extra"}, wantCode: 1, wantErrSub: "unexpected positional"},
		{name: "maint close rejects args", args: []string{"maint", "close", "--force"}, wantCode: 1, wantErrSub: "no arguments"},

		{
			name:     "image import success",
			args:     []string{"image", "import", "/tmp/app.tar", "example.io/app:v1"},
			wantCode: 0,
			verify: func(t *testing.T, h *cliHarness) {
				t.Helper()
				assert.Equal(t, "/tmp/app.tar", h.trSvc.imageImportTar)
				assert.Equal(t, "example.io/app:v1", h.trSvc.imageImportTag)
			},
		},
		{
			name:     "image pre-pull success",
			args:     []string{"image", "pre-pull", "ghcr.io/org/img@sha256:" + strings.Repeat("a", 64)},
			wantCode: 0,
			verify: func(t *testing.T, h *cliHarness) {
				t.Helper()
				assert.Equal(t, "ghcr.io/org/img@sha256:"+strings.Repeat("a", 64), h.trSvc.imagePrePullRef)
			},
		},
		{
			name:     "image retag success",
			args:     []string{"image", "retag", "example.io/app:v1", "@sha256:" + strings.Repeat("b", 64)},
			wantCode: 0,
			verify: func(t *testing.T, h *cliHarness) {
				t.Helper()
				assert.Equal(t, "example.io/app:v1", h.trSvc.imageRetagTag)
				assert.Equal(t, "@sha256:"+strings.Repeat("b", 64), h.trSvc.imageRetagDigest)
			},
		},
		{
			name:     "image reclaim success",
			args:     []string{"image", "reclaim"},
			wantCode: 0,
			verify: func(t *testing.T, h *cliHarness) {
				t.Helper()
				assert.True(t, h.trSvc.imageReclaimHit)
			},
		},
		{name: "image missing subcommand", args: []string{"image"}, wantCode: 1, wantErrSub: "requires subcommand"},
		{name: "image unknown subcommand", args: []string{"image", "list"}, wantCode: 1, wantErrSub: "unknown image subcommand"},
		{name: "image import wrong args", args: []string{"image", "import", "/tmp/app.tar"}, wantCode: 1, wantErrSub: "2 arguments"},
		{name: "image pre-pull wrong args", args: []string{"image", "pre-pull"}, wantCode: 1, wantErrSub: "1 argument"},
		{name: "image retag wrong args", args: []string{"image", "retag", "tag"}, wantCode: 1, wantErrSub: "2 arguments"},
		{name: "image reclaim extra arg", args: []string{"image", "reclaim", "extra"}, wantCode: 1, wantErrSub: "no arguments"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newCLIHarness(t)
			var out, errBuf bytes.Buffer
			code := run(context.Background(), tc.args, &out, &errBuf, h.deps)
			assert.Equal(t, tc.wantCode, code)
			if tc.wantErrSub != "" {
				assert.Contains(t, errBuf.String(), tc.wantErrSub)
			}
			if tc.verify != nil {
				tc.verify(t, h)
			}
		})
	}
}

func TestCLIVerify(t *testing.T) {
	passReport := &verify.Report{
		Suite:  "host",
		Passed: 1,
		Results: []verify.CheckResult{
			{ID: "V-H0", Name: "Host custody", Status: verify.StatusPass, Details: "ok"},
		},
	}
	failReport := &verify.Report{
		Suite:  "all",
		Failed: 1,
		Results: []verify.CheckResult{
			{ID: "V-N1", Name: "PF ready", Status: verify.StatusFail, Error: "pf disabled"},
		},
	}

	t.Run("text pass exits 0", func(t *testing.T) {
		h := newCLIHarness(t)
		h.verifySvc.report = passReport
		var out, errBuf bytes.Buffer
		code := run(context.Background(), []string{"verify", "--suite", "host"}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code)
		assert.Equal(t, "host", h.verifySvc.suite)
		assert.Contains(t, out.String(), "[PASS] V-H0")
		assert.Empty(t, errBuf.String())
	})

	t.Run("json pass exits 0", func(t *testing.T) {
		h := newCLIHarness(t)
		h.verifySvc.report = passReport
		var out, errBuf bytes.Buffer
		code := run(context.Background(), []string{"verify", "--suite", "host", "--json"}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code)
		var decoded verify.Report
		require.NoError(t, json.Unmarshal(out.Bytes(), &decoded))
		assert.Equal(t, 1, decoded.Passed)
		assert.Empty(t, errBuf.String())
	})

	t.Run("failed report exits 1", func(t *testing.T) {
		h := newCLIHarness(t)
		h.verifySvc.report = failReport
		var out, errBuf bytes.Buffer
		code := run(context.Background(), []string{"verify"}, &out, &errBuf, h.deps)
		assert.Equal(t, 1, code)
		assert.Contains(t, out.String(), "[FAIL] V-N1")
	})

	t.Run("verifier error exits 1", func(t *testing.T) {
		h := newCLIHarness(t)
		h.verifySvc.err = errors.New("unknown suite")
		var out, errBuf bytes.Buffer
		code := run(context.Background(), []string{"verify", "--suite", "bad"}, &out, &errBuf, h.deps)
		assert.Equal(t, 1, code)
		assert.Contains(t, errBuf.String(), "unknown suite")
	})

	t.Run("invalid verify flag exits 1", func(t *testing.T) {
		h := newCLIHarness(t)
		var out, errBuf bytes.Buffer
		code := run(context.Background(), []string{"verify", "--bad"}, &out, &errBuf, h.deps)
		assert.Equal(t, 1, code)
		assert.Contains(t, errBuf.String(), "flag provided")
	})
}

type mockRunnerFunc func(spec transport.CmdSpec) (transport.CmdResult, error)

func (f mockRunnerFunc) Run(_ context.Context, spec transport.CmdSpec) (transport.CmdResult, error) {
	return f(spec)
}

func TestWiringHelpers(t *testing.T) {
	t.Run("defaultDeps constructs valid production dependencies", func(t *testing.T) {
		d := defaultDeps(io.Discard)
		assert.Equal(t, vm.DefaultStateDir, d.vmPaths.StateDir)
		assert.NotNil(t, d.newVM(nil, nil, d.pfReady))
		assert.NotNil(t, d.newTransport())
		assert.NotNil(t, d.newVerifier(""))
		pfSup := d.newPFSup(15 * time.Second)
		assert.NotNil(t, pfSup)
		typedPF, ok := pfSup.(*transport.PFSupervisor)
		require.True(t, ok)
		assert.NotNil(t, typedPF.K8sHook)
		assert.NotNil(t, d.newWGSup())
		ch, stop := d.signalChannel()
		assert.NotNil(t, ch)
		stop()
	})

	t.Run("defaultDepsWith wires vm supervisor stderr log and PFReady", func(t *testing.T) {
		root := t.TempDir()
		vmPaths := vm.DefaultHostPaths()
		vmPaths.StateDir = filepath.Join(root, "state")
		require.NoError(t, os.MkdirAll(vmPaths.VMDir(), 0o750))
		tPaths := transport.DefaultPaths()
		tPaths.StateDir = vmPaths.StateDir
		tPaths.ClusterSpec = vmPaths.ClusterSpecPath()

		runner := mockRunnerFunc(func(spec transport.CmdSpec) (transport.CmdResult, error) {
			if spec.Name == tPaths.PFctlBin {
				switch strings.Join(spec.Args, " ") {
				case "-si":
					return transport.CmdResult{Stdout: []byte("Status: Enabled\n")}, nil
				case "-sr":
					return transport.CmdResult{Stdout: []byte("anchor \"io.berth\"\nanchor \"com.apple/*\"\nanchor \"com.apple.internet-sharing/*\"\n")}, nil
				case "-sn":
					return transport.CmdResult{Stdout: []byte("nat-anchor \"com.apple/*\"\nnat-anchor \"com.apple.internet-sharing/*\"\nrdr-anchor \"io.berth\"\nrdr-anchor \"com.apple/*\"\nrdr-anchor \"com.apple.internet-sharing/*\"\n")}, nil
				case "-a io.berth -sr":
					spec := config.DefaultSpec()
					rules, err := transport.RenderPFAnchor(&spec, transport.PFAnchorState{})
					return transport.CmdResult{Stdout: []byte(rules)}, err
				}
			}
			return transport.CmdResult{}, errors.New("unexpected")
		})

		d := defaultDepsWith(
			vmPaths,
			tPaths,
			runner,
			nil,
			func(_, _ string) (uint32, uint32, error) { return 300, 300, nil },
			slog.New(slog.NewTextHandler(io.Discard, nil)),
		)
		require.NoError(t, d.pfReady(context.Background(), true))
		require.NoError(t, d.pfReady(context.Background(), false))
		require.NoError(t, d.reconcileClosedPF(context.Background()))

		spec := config.DefaultSpec()
		sup, err := d.newVMSup(&spec, make(chan os.Signal, 1))
		require.NoError(t, err)
		cd, ok := sup.(closingDaemon)
		require.True(t, ok)
		vmSup, ok := cd.inner.(*vm.Supervisor)
		require.True(t, ok)
		assert.NotNil(t, vmSup.Stderr)
		errLogInfo, err := os.Lstat(vmPaths.VFKitErrLogPath())
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), errLogInfo.Mode().Perm())
		// Create vm-inhibit so Supervisor.Run exits cleanly and closingDaemon closes vfkit.err.log.
		require.NoError(t, os.WriteFile(vmPaths.VMInhibitPath(), []byte("stop\n"), 0o600))
		require.NoError(t, cd.Run(context.Background()))

		dBadLookup := defaultDepsWith(
			vmPaths, tPaths, runner, nil,
			func(_, _ string) (uint32, uint32, error) { return 0, 0, errors.New("no such user") },
			nil,
		)
		_, err = dBadLookup.newVMSup(&spec, nil)
		require.ErrorContains(t, err, "no such user")
	})

	t.Run("ensurePhaseAKeys keeps guest keys in memory until commitPhaseAGuestKeys", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		vmPaths := vm.DefaultHostPaths()
		vmPaths.StateDir = stateDir
		tPaths := transport.DefaultPaths()
		tPaths.StateDir = stateDir
		tPaths.HostWGPrivateKey = filepath.Join(stateDir, "wg-host.key")
		tPaths.HostWGPublicKey = filepath.Join(stateDir, "wg-host.pub")
		tPaths.GuestWGPublicKey = filepath.Join(stateDir, "wg-guest.pub")

		keygenCalls := 0
		runner := mockRunnerFunc(func(spec transport.CmdSpec) (transport.CmdResult, error) {
			if spec.Name != sshKeygenBin {
				return transport.CmdResult{}, errors.New("unexpected binary")
			}
			keygenCalls++
			var target string
			for i := 0; i+1 < len(spec.Args); i++ {
				if spec.Args[i] == "-f" {
					target = spec.Args[i+1]
				}
			}
			require.NotEmpty(t, target)
			require.NoError(t, os.WriteFile(target, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600))
			require.NoError(t, os.WriteFile(target+".pub", []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test\n"), 0o600))
			return transport.CmdResult{}, nil
		})

		spec := config.DefaultSpec()
		var chowned []string
		recordChown := func(path string, uid, gid int) error {
			assert.Equal(t, 0, uid)
			assert.Equal(t, 0, gid)
			chowned = append(chowned, path)
			return nil
		}
		keys1, err := ensurePhaseAKeys(context.Background(), vmPaths, tPaths, runner, recordChown)
		require.NoError(t, err)
		assert.Equal(t, 2, keygenCalls)
		assert.Len(t, chowned, 4) // op priv, op pub, wg-host.key temp, wg-host.pub temp
		require.NoError(t, transport.ValidateWGKey(keys1.HostWGPublicKey))
		require.NoError(t, transport.ValidateWGKey(keys1.GuestWGPrivateKey))
		require.NoError(t, transport.ValidateWGKey(keys1.GuestWGPublicKey))

		// Before commitPhaseAGuestKeys, neither wg-guest.pub, wg-guest.key, nor guest_known_hosts exists on host disk.
		_, err = os.Lstat(filepath.Join(stateDir, "wg-guest.key"))
		require.ErrorIs(t, err, os.ErrNotExist)
		_, err = os.Lstat(tPaths.GuestWGPublicKey)
		require.ErrorIs(t, err, os.ErrNotExist)
		_, err = os.Lstat(vmPaths.GuestKnownHostsPath())
		require.ErrorIs(t, err, os.ErrNotExist)
		hostPrivInfo, err := os.Lstat(tPaths.HostWGPrivateKey)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), hostPrivInfo.Mode().Perm())
		hostPubInfo, err := os.Lstat(tPaths.HostWGPublicKey)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), hostPubInfo.Mode().Perm())

		// Commit guest public identity files only after Phase A succeeds, asserting 0:0 chown on both.
		require.NoError(t, commitPhaseAGuestKeys(vmPaths, tPaths, &spec, keys1, recordChown))
		assert.Len(t, chowned, 6) // + wg-guest.pub temp, guest_known_hosts temp
		guestPubInfo, err := os.Lstat(tPaths.GuestWGPublicKey)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), guestPubInfo.Mode().Perm())
		guestPub1, err := os.ReadFile(tPaths.GuestWGPublicKey)
		require.NoError(t, err)
		assert.Equal(t, keys1.GuestWGPublicKey, strings.TrimSpace(string(guestPub1)))
		khData, err := os.ReadFile(vmPaths.GuestKnownHostsPath())
		require.NoError(t, err)
		assert.Contains(t, string(khData), "10.99.0.1 ssh-ed25519 ")

		// Second ensurePhaseAKeys reuses host SSH & host WG keys (only 1 ssh-keygen call for fresh guest host key),
		// generates fresh in-memory guest keys, and leaves committed files untouched until commitPhaseAGuestKeys runs.
		keys2, err := ensurePhaseAKeys(context.Background(), vmPaths, tPaths, runner, recordChown)
		require.NoError(t, err)
		assert.Equal(t, 3, keygenCalls)
		assert.Equal(t, keys1.OperatorSSHPubKey, keys2.OperatorSSHPubKey)
		assert.Equal(t, keys1.HostWGPublicKey, keys2.HostWGPublicKey)
		assert.NotEqual(t, keys1.GuestWGPrivateKey, keys2.GuestWGPrivateKey)
		assert.NotEqual(t, keys1.GuestWGPublicKey, keys2.GuestWGPublicKey)
		guestPubStillOld, err := os.ReadFile(tPaths.GuestWGPublicKey)
		require.NoError(t, err)
		assert.Equal(t, keys1.GuestWGPublicKey, strings.TrimSpace(string(guestPubStillOld)))

		require.NoError(t, commitPhaseAGuestKeys(vmPaths, tPaths, &spec, keys2, recordChown))
		guestPub2, err := os.ReadFile(tPaths.GuestWGPublicKey)
		require.NoError(t, err)
		assert.Equal(t, keys2.GuestWGPublicKey, strings.TrimSpace(string(guestPub2)))
		_, err = os.Lstat(filepath.Join(stateDir, "wg-guest.key"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("translateGuestBundle fails if wg0.conf missing", func(t *testing.T) {
		_, _, err := translateGuestBundle([]transport.GuestArtifact{{Path: "/etc/nftables.conf", Mode: 0o644, Content: "table inet berth {}"}})
		require.ErrorContains(t, err, "wg0.conf")
	})

	t.Run("ensureOperatorSSHKeypair rejects symlink private key", func(t *testing.T) {
		dir := t.TempDir()
		realFile := filepath.Join(dir, "real")
		require.NoError(t, os.WriteFile(realFile, []byte("x"), 0o600))
		link := filepath.Join(dir, "link")
		require.NoError(t, os.Symlink(realFile, link))

		_, err := ensureOperatorSSHKeypair(context.Background(), nil, link, link+".pub", nil)
		require.Error(t, err)
	})

	t.Run("openAppendLogNoFollow rejects symlink", func(t *testing.T) {
		dir := t.TempDir()
		realFile := filepath.Join(dir, "real.log")
		require.NoError(t, os.WriteFile(realFile, []byte("x"), 0o600))
		link := filepath.Join(dir, "vfkit.err.log")
		require.NoError(t, os.Symlink(realFile, link))

		_, err := openAppendLogNoFollow(link)
		require.Error(t, err)
	})

	t.Run("ensureWGKeypair rejects invalid existing key", func(t *testing.T) {
		dir := t.TempDir()
		priv := filepath.Join(dir, "wg.key")
		pub := filepath.Join(dir, "wg.pub")
		require.NoError(t, os.WriteFile(priv, []byte("not-a-key\n"), 0o600))
		require.NoError(t, os.WriteFile(pub, []byte(testWGKey(t, 7)+"\n"), 0o600))

		_, err := ensureWGKeypair(priv, pub, nil)
		require.ErrorContains(t, err, "invalid existing private key")
	})

	t.Run("ensureStateDirExists rejects non-directory", func(t *testing.T) {
		filePath := filepath.Join(t.TempDir(), "notadir")
		require.NoError(t, os.WriteFile(filePath, []byte("x"), 0o600))
		require.ErrorContains(t, ensureStateDirExists(filePath), "real directory")
	})

	t.Run("reconcileClosedPF invokes ForceCloseHostPF without guest SSH", func(t *testing.T) {
		root := t.TempDir()
		tPaths := transport.DefaultPaths()
		tPaths.StateDir = root
		tPaths.ClusterSpec = filepath.Join(root, "cluster-spec.json")
		tPaths.IngressOpen = filepath.Join(root, "ingress.open")
		tPaths.PFConf = filepath.Join(root, "pf.berth.conf")
		tPaths.PFAnchor = filepath.Join(root, "io.berth")
		spec := config.DefaultSpec()
		specJSON, err := spec.MarshalCanonicalJSON()
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(tPaths.ClusterSpec, specJSON, 0o600))
		require.NoError(t, os.WriteFile(tPaths.IngressOpen, []byte("open\n"), 0o600))

		var sawStateList bool
		runner := mockRunnerFunc(func(cmd transport.CmdSpec) (transport.CmdResult, error) {
			if cmd.Name == tPaths.SSHBin {
				return transport.CmdResult{}, errors.New("ForceCloseHostPF must never invoke SSH")
			}
			switch cmd.Name {
			case tPaths.SysctlBin:
				return transport.CmdResult{Stdout: []byte("1\n")}, nil
			case tPaths.IfconfigBin:
				if len(cmd.Args) == 1 && cmd.Args[0] == transport.ExternalInterface {
					return transport.CmdResult{Stdout: []byte("en0: flags=8863<UP>\n\tinet 192.0.2.20 netmask 0xffffff00\n")}, nil
				}
				return transport.CmdResult{Stderr: []byte("interface bridge100 does not exist")}, errors.New("no interface")
			case tPaths.PFctlBin:
				joined := strings.Join(cmd.Args, " ")
				switch joined {
				case "-si":
					return transport.CmdResult{Stdout: []byte("Status: Enabled\n")}, nil
				case "-sr":
					return transport.CmdResult{Stdout: []byte("anchor \"io.berth\"\nanchor \"com.apple/*\"\nanchor \"com.apple.internet-sharing/*\"\n")}, nil
				case "-sn":
					return transport.CmdResult{Stdout: []byte("nat-anchor \"com.apple/*\"\nnat-anchor \"com.apple.internet-sharing/*\"\nrdr-anchor \"io.berth\"\nrdr-anchor \"com.apple/*\"\nrdr-anchor \"com.apple.internet-sharing/*\"\n")}, nil
				case "-ss":
					sawStateList = true
					return transport.CmdResult{Stdout: []byte("")}, nil
				default:
					return transport.CmdResult{}, nil
				}
			}
			return transport.CmdResult{}, nil
		})
		require.NoError(t, reconcileClosedPF(context.Background(), tPaths, runner, nil))
		assert.True(t, sawStateList)
		_, err = os.Lstat(tPaths.IngressOpen)
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("buildPhaseAInputs rejects invalid WireGuard key", func(t *testing.T) {
		spec := config.DefaultSpec()
		_, err := buildPhaseAInputs(&spec, phaseAKeyMaterial{
			GuestWGPrivateKey: "bad",
			HostWGPublicKey:   "bad",
		}, false, "")
		require.ErrorContains(t, err, "render guest transport bundle")
	})

	t.Run("deps.log falls back to discard logger when nil", func(t *testing.T) {
		var zero deps
		assert.NotNil(t, zero.log())
	})
}
