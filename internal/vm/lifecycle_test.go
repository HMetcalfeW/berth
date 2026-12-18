package vm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"berth.io/berth/internal/config"
)

func setupTestController(t *testing.T) (*Controller, *config.ClusterSpec, *fakeCmdRunner, *fakeProcessRunner) {
	t.Helper()
	paths := testHostPaths(t)
	require.NoError(t, os.MkdirAll(paths.LaunchDaemonsDir, 0o750))

	spec := testClusterSpec(t)
	vfkitBin := filepath.Join(shortTempDir(t), "vfkit")
	spec.VM.VFKitPath = vfkitBin
	spec.VM.VFKitSHA256 = writeFakeBinary(t, vfkitBin, []byte("vfkit-binary"))

	cmdRunner := &fakeCmdRunner{}
	procRunner := &fakeProcessRunner{}
	clk := newFakeClock()
	rec := &chownRecorder{}

	ctrl := &Controller{
		Paths:         paths,
		CmdRunner:     cmdRunner,
		ProcessRunner: procRunner,
		Clock:         clk,
		Statfs: func(_ string, st *unix.Statfs_t) error {
			st.Bsize = 4096
			st.Bavail = (64 << 30) / 4096
			return nil
		},
		Stat:  unix.Stat,
		Chown: rec.fn(),
		LookupIdentity: func(string, string) (uint32, uint32, error) {
			return 499, 499, nil
		},
		PFReady:           func(context.Context, bool) error { return nil },
		HasOpenDiskFDs:    func(context.Context, []string) (bool, error) { return false, nil },
		ReconcileClosedPF: func(context.Context) error { return nil },
		DropPrivileges:    true,
		Logger:            discardLogger(),
	}
	return ctrl, spec, cmdRunner, procRunner
}

func wirePhaseACmdHandlers(t *testing.T, paths HostPaths, cmdRunner *fakeCmdRunner) {
	t.Helper()
	cmdRunner.handler = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case hdiutilPath:
			require.NoError(t, os.WriteFile(paths.PhaseASeedISOPath(), []byte("iso"), 0o600))
			return nil, nil
		case tarPath:
			if len(args) >= 1 && args[0] == "-tf" {
				return []byte("meta-data\nuser-data\n"), nil
			}
			if len(args) >= 4 && args[0] == "-xzf" {
				writeFakeRawImage(t, filepath.Join(args[3], "ubuntu-24.04-server-cloudimg-arm64.img"))
				return nil, nil
			}
		case launchctlPath:
			if len(args) >= 1 && args[0] == "print" {
				return nil, errors.New("not loaded")
			}
			return nil, nil
		}
		return nil, nil
	}
}

func TestNewControllerAndDefaultHelpers(t *testing.T) {
	paths := testHostPaths(t)
	ctrl := NewController(paths, discardLogger())
	assert.Equal(t, paths, ctrl.Paths)
	assert.True(t, ctrl.DropPrivileges)
	assert.NotNil(t, ctrl.CmdRunner)
	assert.NotNil(t, ctrl.ProcessRunner)
	assert.NotNil(t, ctrl.HasOpenDiskFDs)
	assert.NotNil(t, ctrl.KillVFKit)

	t.Run("NewController default helpers exercise cleanly", func(t *testing.T) {
		open, err := ctrl.HasOpenDiskFDs(context.Background(), nil)
		require.NoError(t, err)
		assert.False(t, open)
		fakeRun := &fakeCmdRunner{}
		require.NoError(t, defaultVFKitKiller(fakeRun)(context.Background()))
		assert.Len(t, fakeRun.recorded(), 1)
	})

	t.Run("DefaultHasOpenDiskFDs positive, negative, and missing paths", func(t *testing.T) {
		dir := shortTempDir(t)
		disk := filepath.Join(dir, "root.img")
		require.NoError(t, os.WriteFile(disk, []byte("x"), 0o600))

		// No existing files short-circuits without invoking lsof.
		emptyRunner := &fakeCmdRunner{}
		open, err := DefaultHasOpenDiskFDs(context.Background(), emptyRunner, []string{filepath.Join(dir, "missing.img")})
		require.NoError(t, err)
		assert.False(t, open)
		assert.Empty(t, emptyRunner.recorded())

		// Open PID returned by lsof -> true (verifying -t -w -- flags).
		openRunner := &fakeCmdRunner{handler: func(_ context.Context, name string, args ...string) ([]byte, error) {
			assert.Equal(t, lsofPath, name)
			assert.Equal(t, []string{"-t", "-w", "--", disk}, args)
			return []byte("1234\n"), nil
		}}
		open, err = DefaultHasOpenDiskFDs(context.Background(), openRunner, []string{disk})
		require.NoError(t, err)
		assert.True(t, open)

		// Exit 0 with non-numeric noise -> false.
		noiseRunner := &fakeCmdRunner{handler: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("warning: non-pid\n"), nil
		}}
		open, err = DefaultHasOpenDiskFDs(context.Background(), noiseRunner, []string{disk})
		require.NoError(t, err)
		assert.False(t, open)

		// Exit 1 with numeric PIDs (partial match across multiple disks) -> true, nil!
		partialRunner := &fakeCmdRunner{handler: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("4242\n"), fakeExitError{code: 1, msg: "exit status 1"}
		}}
		open, err = DefaultHasOpenDiskFDs(context.Background(), partialRunner, []string{disk})
		require.NoError(t, err)
		assert.True(t, open)

		// Exit 1 with empty output -> false (lsof standard for no matches).
		closedRunner := &fakeCmdRunner{handler: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return nil, fakeExitError{code: 1, msg: "exit status 1"}
		}}
		open, err = DefaultHasOpenDiskFDs(context.Background(), closedRunner, []string{disk})
		require.NoError(t, err)
		assert.False(t, open)

		// Exit 2 (usage/error) even with empty output -> error (fail closed).
		usageErrRunner := &fakeCmdRunner{handler: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return nil, fakeExitError{code: 2, msg: "exit status 2"}
		}}
		_, err = DefaultHasOpenDiskFDs(context.Background(), usageErrRunner, []string{disk})
		require.Error(t, err)

		// Exit 1 with stderr diagnostic -> error.
		errRunner := &fakeCmdRunner{handler: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("lsof: permission denied"), fakeExitError{code: 1, msg: "exit status 1"}
		}}
		_, err = DefaultHasOpenDiskFDs(context.Background(), errRunner, []string{disk})
		require.Error(t, err)

		_, err = DefaultHasOpenDiskFDs(context.Background(), nil, []string{disk})
		require.Error(t, err)
	})

	t.Run("DefaultKillVFKit runs pkill -KILL -u _berth -x vfkit", func(t *testing.T) {
		runner := &fakeCmdRunner{}
		require.NoError(t, DefaultKillVFKit(context.Background(), runner))
		calls := runner.recorded()
		require.Len(t, calls, 1)
		assert.Equal(t, pkillPath, calls[0].name)
		assert.Equal(t, []string{"-KILL", "-u", DefaultServiceUser, "-x", "vfkit"}, calls[0].args)

		require.Error(t, DefaultKillVFKit(context.Background(), nil))

		// Exit 1 with empty output means no matching process -> nil.
		noMatchRunner := &fakeCmdRunner{handler: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return nil, fakeExitError{code: 1, msg: "exit status 1"}
		}}
		require.NoError(t, DefaultKillVFKit(context.Background(), noMatchRunner))

		// Exit 2 (even with empty output) or stderr output -> error.
		usageRunner := &fakeCmdRunner{handler: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return nil, fakeExitError{code: 2, msg: "exit status 2"}
		}}
		require.Error(t, DefaultKillVFKit(context.Background(), usageRunner))

		errRunner := &fakeCmdRunner{handler: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("eperm"), fakeExitError{code: 1, msg: "exit status 1"}
		}}
		require.Error(t, DefaultKillVFKit(context.Background(), errRunner))
	})
}

func TestControllerUpPhaseA(t *testing.T) {
	t.Run("happy path with raw image installs EFI, cleans PhaseADir, clears vm-inhibit, and starts Phase B", func(t *testing.T) {
		ctrl, spec, cmdRunner, procRunner := setupTestController(t)
		ctrl.Clock = RealClock{}
		wirePhaseACmdHandlers(t, ctrl.Paths, cmdRunner)

		rawSrc := filepath.Join(shortTempDir(t), "ubuntu-raw.img")
		writeFakeRawImage(t, rawSrc)
		rawDigest, err := FileSHA256(rawSrc)
		require.NoError(t, err)
		in := testPhaseAInputs(t)

		var pfStrictChecked bool
		ctrl.PFReady = func(_ context.Context, strict bool) error {
			pfStrictChecked = strict
			// PFReady runs right before RunVFKit: vm-inhibit, disks, and seed.iso must already exist!
			assert.True(t, pathExists(ctrl.Paths.VMInhibitPath()))
			assert.True(t, pathExists(ctrl.Paths.RootDiskPath()))
			assert.True(t, pathExists(ctrl.Paths.PhaseASeedISOPath()))
			return nil
		}

		procRunner.handler = func(_ context.Context, ps ProcessSpec) (RunningProcess, error) {
			joined := strings.Join(ps.Args, " ")
			assert.Contains(t, joined, ",create")
			assert.Contains(t, joined, "seed.iso,readonly,deviceId=berth-seed")
			assert.Contains(t, joined, ",deviceId=berth-root")
			assert.Contains(t, joined, ",deviceId=berth-vol-0")
			require.NotNil(t, ps.Credential)
			assert.Equal(t, uint32(499), ps.Credential.Uid)
			// Simulate guest finishing Phase A: writes EFI store + nonce to console.log.
			require.NoError(t, os.WriteFile(ctrl.Paths.PhaseAEFIVarsPath(), []byte("efi-vars-state"), 0o600))
			require.NoError(t, os.WriteFile(ctrl.Paths.PhaseAConsoleLogPath(), []byte("BERTH_PHASE_A_OK="+in.CompletionNonce+"\n"), 0o600))
			p := newFakeProcess(9001)
			p.exit(nil)
			return p, nil
		}

		var hookOrder []string
		err = ctrl.UpPhaseA(context.Background(), spec, UpPhaseAOptions{
			SourceRawImagePath: rawSrc,
			ImageSHA256:        rawDigest,
			PhaseAInputs:       in,
			OnPhaseAVerified: func(context.Context) error {
				// Must run AFTER EFI installed & PhaseADir deleted, BEFORE vm-inhibit cleared / Phase B promoted!
				assert.True(t, pathExists(ctrl.Paths.EFIVarsPath()))
				assert.False(t, pathExists(ctrl.Paths.PhaseADir))
				assert.True(t, pathExists(ctrl.Paths.VMInhibitPath()))
				for _, call := range cmdRunner.recorded() {
					if call.name == launchctlPath && len(call.args) >= 2 && call.args[0] == "bootstrap" {
						assert.NotContains(t, call.args[2], ServiceLabelWG)
						assert.NotContains(t, call.args[2], ServiceLabelVM)
					}
				}
				hookOrder = append(hookOrder, "verified")
				return nil
			},
			Timeout:      5 * time.Second,
			PollInterval: 100 * time.Millisecond,
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"verified"}, hookOrder)
		assert.True(t, pfStrictChecked, "UpPhaseA must require strictPreLease PF check")

		// Canonical spec persisted at 0600.
		specBytes, err := os.ReadFile(ctrl.Paths.ClusterSpecPath())
		require.NoError(t, err)
		var decoded config.ClusterSpec
		require.NoError(t, json.Unmarshal(specBytes, &decoded))
		assert.Equal(t, spec.Metadata.Name, decoded.Metadata.Name)

		// Sparse root.img + local volume disk + installed EFI store exist.
		rootInfo, err := os.Lstat(ctrl.Paths.RootDiskPath())
		require.NoError(t, err)
		assert.Equal(t, int64(spec.VM.RootDiskGiB)<<30, rootInfo.Size())
		volInfo, err := os.Lstat(ctrl.Paths.LocalVolumeDiskPath("data"))
		require.NoError(t, err)
		assert.Equal(t, int64(2)<<30, volInfo.Size())
		efiBytes, err := os.ReadFile(ctrl.Paths.EFIVarsPath())
		require.NoError(t, err)
		assert.Equal(t, []byte("efi-vars-state"), efiBytes)

		// Ephemeral Phase A dir deleted and vm-inhibit cleared after success.
		assert.False(t, pathExists(ctrl.Paths.PhaseADir))
		assert.False(t, pathExists(ctrl.Paths.VMInhibitPath()))
		// External ingress remains closed after UpPhaseA.
		assert.False(t, pathExists(ctrl.Paths.IngressOpenPath()))
	})

	t.Run("OnPhaseAVerified failure aborts before promotePhaseB and retains vm-inhibit", func(t *testing.T) {
		ctrl, spec, cmdRunner, procRunner := setupTestController(t)
		ctrl.Clock = RealClock{}
		wirePhaseACmdHandlers(t, ctrl.Paths, cmdRunner)
		rawSrc := filepath.Join(shortTempDir(t), "raw.img")
		writeFakeRawImage(t, rawSrc)
		rawDigest, err := FileSHA256(rawSrc)
		require.NoError(t, err)
		in := testPhaseAInputs(t)

		procRunner.handler = func(_ context.Context, _ ProcessSpec) (RunningProcess, error) {
			require.NoError(t, os.WriteFile(ctrl.Paths.PhaseAEFIVarsPath(), []byte("efi"), 0o600))
			require.NoError(t, os.WriteFile(ctrl.Paths.PhaseAConsoleLogPath(), []byte("BERTH_PHASE_A_OK="+in.CompletionNonce+"\n"), 0o600))
			p := newFakeProcess(9055)
			p.exit(nil)
			return p, nil
		}

		err = ctrl.UpPhaseA(context.Background(), spec, UpPhaseAOptions{
			SourceRawImagePath: rawSrc,
			ImageSHA256:        rawDigest,
			PhaseAInputs:       in,
			OnPhaseAVerified:   func(context.Context) error { return errors.New("hook failed") },
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "hook failed")
		assert.True(t, pathExists(ctrl.Paths.VMInhibitPath()))
		for _, call := range cmdRunner.recorded() {
			if call.name == launchctlPath && len(call.args) >= 3 && call.args[0] == "bootstrap" {
				assert.NotContains(t, call.args[2], ServiceLabelWG)
				assert.NotContains(t, call.args[2], ServiceLabelVM)
			}
		}
	})

	t.Run("extracts from pure-Go verified tarball inside PhaseADir when TarballPath set", func(t *testing.T) {
		ctrl, spec, cmdRunner, procRunner := setupTestController(t)
		ctrl.Clock = RealClock{}
		wirePhaseACmdHandlers(t, ctrl.Paths, cmdRunner)
		in := testPhaseAInputs(t)
		rawBody := make([]byte, 1024)
		rawBody[510] = 0x55
		rawBody[511] = 0xaa
		tarball := filepath.Join(shortTempDir(t), "ubuntu.tar.gz")
		tarDigest := writeTestTarGz(t, tarball, []tarMember{
			{name: "ubuntu-24.04-server-cloudimg-arm64.img", body: rawBody},
		})

		procRunner.handler = func(_ context.Context, _ ProcessSpec) (RunningProcess, error) {
			// Ensure temporary extract dir inside PhaseADir was already cleaned up before boot.
			assert.False(t, pathExists(filepath.Join(ctrl.Paths.PhaseADir, "extract")))
			require.NoError(t, os.WriteFile(ctrl.Paths.PhaseAEFIVarsPath(), []byte("efi"), 0o600))
			require.NoError(t, os.WriteFile(ctrl.Paths.PhaseAConsoleLogPath(), []byte("BERTH_PHASE_A_OK="+in.CompletionNonce+"\n"), 0o600))
			p := newFakeProcess(9002)
			p.exit(nil)
			return p, nil
		}
		require.NoError(t, ctrl.UpPhaseA(context.Background(), spec, UpPhaseAOptions{
			TarballPath:       tarball,
			ImageSHA256:       tarDigest,
			PhaseAInputs:      in,
			SkipUserProvision: true,
		}))
		assert.True(t, pathExists(ctrl.Paths.EFIVarsPath()))
	})

	t.Run("refuses to run when vm-inhibit or existing cluster artifacts exist", func(t *testing.T) {
		ctrl, spec, _, procRunner := setupTestController(t)
		require.NoError(t, os.MkdirAll(ctrl.Paths.VMDir(), 0o750))
		require.NoError(t, os.WriteFile(ctrl.Paths.VMInhibitPath(), []byte("prev-failure"), 0o600))
		rawSrc := filepath.Join(shortTempDir(t), "raw.img")
		writeFakeRawImage(t, rawSrc)
		rawDigest, err := FileSHA256(rawSrc)
		require.NoError(t, err)

		err = ctrl.UpPhaseA(context.Background(), spec, UpPhaseAOptions{
			SourceRawImagePath: rawSrc,
			ImageSHA256:        rawDigest,
			PhaseAInputs:       testPhaseAInputs(t),
		})
		require.ErrorIs(t, err, ErrVMInhibited)
		assert.Empty(t, procRunner.recorded())

		// Clear vm-inhibit, then verify existing root.img / efi-vars.bin / local volume disk block berth up.
		require.NoError(t, os.Remove(ctrl.Paths.VMInhibitPath()))
		for _, artifact := range []string{
			ctrl.Paths.RootDiskPath(),
			ctrl.Paths.EFIVarsPath(),
			ctrl.Paths.LocalVolumeDiskPath("data"),
		} {
			require.NoError(t, os.WriteFile(artifact, []byte("existing"), 0o600))
			err = ctrl.UpPhaseA(context.Background(), spec, UpPhaseAOptions{
				SourceRawImagePath: rawSrc,
				ImageSHA256:        rawDigest,
				PhaseAInputs:       testPhaseAInputs(t),
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "run berth destroy before berth up")
			require.NoError(t, os.Remove(artifact))
		}
	})

	t.Run("preflight rejects nil spec, missing or mismatched ImageSHA256, both sources, PF timeout, low free space, and vfkit SHA mismatch", func(t *testing.T) {
		ctrl, spec, cmdRunner, _ := setupTestController(t)
		wirePhaseACmdHandlers(t, ctrl.Paths, cmdRunner)
		rawSrc := filepath.Join(shortTempDir(t), "raw.img")
		writeFakeRawImage(t, rawSrc)
		rawDigest, err := FileSHA256(rawSrc)
		require.NoError(t, err)

		require.Error(t, ctrl.UpPhaseA(context.Background(), nil, UpPhaseAOptions{SourceRawImagePath: rawSrc, ImageSHA256: rawDigest, PhaseAInputs: testPhaseAInputs(t)}))
		require.Error(t, ctrl.UpPhaseA(context.Background(), spec, UpPhaseAOptions{PhaseAInputs: testPhaseAInputs(t)}))
		require.Error(t, ctrl.UpPhaseA(context.Background(), spec, UpPhaseAOptions{SourceRawImagePath: rawSrc, TarballPath: rawSrc, ImageSHA256: rawDigest, PhaseAInputs: testPhaseAInputs(t)}))
		require.Error(t, ctrl.UpPhaseA(context.Background(), spec, UpPhaseAOptions{SourceRawImagePath: rawSrc, PhaseAInputs: testPhaseAInputs(t)}))
		require.Error(t, ctrl.UpPhaseA(context.Background(), spec, UpPhaseAOptions{SourceRawImagePath: rawSrc, ImageSHA256: strings.Repeat("0", 64), PhaseAInputs: testPhaseAInputs(t)}))

		ctrl.Statfs = func(_ string, st *unix.Statfs_t) error {
			st.Bsize = 4096
			st.Bavail = (10 << 30) / 4096
			return nil
		}
		err = ctrl.UpPhaseA(context.Background(), spec, UpPhaseAOptions{
			SourceRawImagePath: rawSrc,
			ImageSHA256:        rawDigest,
			PhaseAInputs:       testPhaseAInputs(t),
		})
		require.ErrorIs(t, err, ErrInsufficientFreeSpace)

		ctrl.Statfs = func(_ string, st *unix.Statfs_t) error {
			st.Bsize = 4096
			st.Bavail = (50 << 30) / 4096
			return nil
		}
		badSpec := *spec
		badSpec.VM.VFKitSHA256 = strings.Repeat("0", 64)
		err = ctrl.UpPhaseA(context.Background(), &badSpec, UpPhaseAOptions{
			SourceRawImagePath: rawSrc,
			ImageSHA256:        rawDigest,
			PhaseAInputs:       testPhaseAInputs(t),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "sha256 mismatch")

		ctrl.PFReady = func(context.Context, bool) error { return errors.New("pf not armed") }
		err = ctrl.UpPhaseA(context.Background(), spec, UpPhaseAOptions{
			SourceRawImagePath: rawSrc,
			ImageSHA256:        rawDigest,
			PhaseAInputs:       testPhaseAInputs(t),
			PFReadyTimeout:     time.Second,
			PollInterval:       500 * time.Millisecond,
		})
		require.ErrorIs(t, err, ErrPFNotReady)
		assert.True(t, pathExists(ctrl.Paths.VMInhibitPath()))
	})

	t.Run("missing nonce, non-zero exit, timeout, and QCOW2 all clean PhaseADir and retain vm-inhibit", func(t *testing.T) {
		cases := []struct {
			name      string
			qcow      bool
			instant   bool
			procFn    func(t *testing.T, paths HostPaths) *fakeProcess
			wantErrIs error
		}{
			{
				name:      "QCOW2 source rejected",
				qcow:      true,
				wantErrIs: ErrQCOW2Unsupported,
			},
			{
				name: "missing completion nonce",
				procFn: func(t *testing.T, paths HostPaths) *fakeProcess {
					t.Helper()
					require.NoError(t, os.WriteFile(paths.PhaseAConsoleLogPath(), []byte("failed apt-get\n"), 0o600))
					p := newFakeProcess(9101)
					p.exit(nil)
					return p
				},
				wantErrIs: ErrPhaseANonceMissing,
			},
			{
				name: "non-zero vfkit exit",
				procFn: func(t *testing.T, paths HostPaths) *fakeProcess {
					t.Helper()
					require.NoError(t, os.WriteFile(paths.PhaseAConsoleLogPath(), []byte("kernel panic\n"), 0o600))
					p := newFakeProcess(9102)
					p.exit(errors.New("exit status 1"))
					return p
				},
			},
			{
				name:    "Phase A deadline timeout kills vfkit",
				instant: true,
				procFn: func(t *testing.T, paths HostPaths) *fakeProcess {
					t.Helper()
					require.NoError(t, os.WriteFile(paths.PhaseAConsoleLogPath(), []byte("hung\n"), 0o600))
					p := newFakeProcess(9103)
					p.onKill = func() { p.exit(errors.New("killed")) }
					return p
				},
				wantErrIs: ErrPhaseANonceMissing,
			},
			{
				name: "missing EFI vars after Phase A exit",
				procFn: func(t *testing.T, paths HostPaths) *fakeProcess {
					t.Helper()
					nonce := testPhaseAInputs(t).CompletionNonce
					require.NoError(t, os.WriteFile(paths.PhaseAConsoleLogPath(), []byte("BERTH_PHASE_A_OK="+nonce+"\n"), 0o600))
					p := newFakeProcess(9104)
					p.exit(nil)
					return p
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ctrl, spec, cmdRunner, procRunner := setupTestController(t)
				if !tc.instant {
					ctrl.Clock = RealClock{}
				}
				wirePhaseACmdHandlers(t, ctrl.Paths, cmdRunner)
				src := filepath.Join(shortTempDir(t), "src.img")
				if tc.qcow {
					writeFakeQCOW2Image(t, src)
				} else {
					writeFakeRawImage(t, src)
				}
				srcDigest, err := FileSHA256(src)
				require.NoError(t, err)
				if tc.procFn != nil {
					procRunner.handler = func(_ context.Context, _ ProcessSpec) (RunningProcess, error) {
						return tc.procFn(t, ctrl.Paths), nil
					}
				}

				err = ctrl.UpPhaseA(context.Background(), spec, UpPhaseAOptions{
					SourceRawImagePath: src,
					ImageSHA256:        srcDigest,
					PhaseAInputs:       testPhaseAInputs(t),
					Timeout:            2 * time.Second,
					PollInterval:       100 * time.Millisecond,
				})
				require.Error(t, err)
				if tc.wantErrIs != nil {
					require.ErrorIs(t, err, tc.wantErrIs)
				}
				// PhaseADir MUST be deleted immediately on every error/timeout!
				assert.False(t, pathExists(ctrl.Paths.PhaseADir))
				// vm-inhibit MUST remain set so launchd never auto-restarts an incomplete guest!
				assert.True(t, pathExists(ctrl.Paths.VMInhibitPath()))
			})
		}
	})
}

func TestControllerStopAndStart(t *testing.T) {
	t.Run("Stop creates missing RootRunDir, writes stop-requested, sends ACPI Stop, and waits for 0 open FDs", func(t *testing.T) {
		ctrl, _, _, _ := setupTestController(t)
		require.NoError(t, EnsureHostDirs(ctrl.Paths, testIdentity(), nil, discardLogger()))
		require.NoError(t, os.RemoveAll(ctrl.Paths.RootRunDir))
		writeFakeRawImage(t, ctrl.Paths.RootDiskPath())

		httpDoer := &fakeHTTPDoer{}
		ctrl.HTTPClient = httpDoer
		var checks atomic.Int32
		ctrl.HasOpenDiskFDs = func(_ context.Context, disks []string) (bool, error) {
			assert.Contains(t, disks, ctrl.Paths.RootDiskPath())
			return checks.Add(1) < 3, nil
		}

		require.NoError(t, ctrl.Stop(context.Background(), StopOptions{Timeout: 5 * time.Second, PollInterval: 100 * time.Millisecond}))
		assert.True(t, pathExists(ctrl.Paths.StopRequestedPath()))
		assert.Equal(t, 1, httpDoer.count())
		assert.Equal(t, int32(3), checks.Load())
	})

	t.Run("Stop tolerates ECONNREFUSED on stale socket when disks closed and errors when disks remain open", func(t *testing.T) {
		ctrl, _, _, _ := setupTestController(t)
		require.NoError(t, EnsureHostDirs(ctrl.Paths, testIdentity(), nil, discardLogger()))
		writeFakeRawImage(t, ctrl.Paths.RootDiskPath())

		ctrl.HTTPClient = &fakeHTTPDoer{handler: func(*http.Request, string) (*http.Response, error) {
			return nil, unix.ECONNREFUSED
		}}
		require.NoError(t, ctrl.Stop(context.Background(), StopOptions{Timeout: time.Second, PollInterval: 100 * time.Millisecond}))

		ctrl.HasOpenDiskFDs = func(context.Context, []string) (bool, error) { return true, nil }
		err := ctrl.Stop(context.Background(), StopOptions{Timeout: time.Second, PollInterval: 500 * time.Millisecond})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "timed out")
	})

	t.Run("Start clears stop-requested, preserves ingress.open, and enforces vm-inhibit & disk checks", func(t *testing.T) {
		ctrl, _, cmdRunner, _ := setupTestController(t)
		require.NoError(t, EnsureHostDirs(ctrl.Paths, testIdentity(), nil, discardLogger()))
		writeFakeRawImage(t, ctrl.Paths.RootDiskPath())
		require.NoError(t, os.WriteFile(ctrl.Paths.EFIVarsPath(), []byte("efi"), 0o600))
		require.NoError(t, os.WriteFile(ctrl.Paths.StopRequestedPath(), []byte("stop"), 0o600))
		require.NoError(t, os.WriteFile(ctrl.Paths.IngressOpenPath(), []byte("open"), 0o600))

		cmdRunner.handler = func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "print" {
				return []byte("state = not running\n"), nil
			}
			return nil, nil
		}

		require.NoError(t, ctrl.Start(context.Background()))
		assert.False(t, pathExists(ctrl.Paths.StopRequestedPath()))
		assert.True(t, pathExists(ctrl.Paths.IngressOpenPath()), "Start must never alter ingress.open")

		// Refuses when vm-inhibit exists.
		require.NoError(t, os.WriteFile(ctrl.Paths.VMInhibitPath(), []byte("inhibit"), 0o600))
		require.ErrorIs(t, ctrl.Start(context.Background()), ErrVMInhibited)
		require.NoError(t, os.Remove(ctrl.Paths.VMInhibitPath()))

		// Refuses when efi-vars.bin missing.
		require.NoError(t, os.Remove(ctrl.Paths.EFIVarsPath()))
		require.Error(t, ctrl.Start(context.Background()))
	})
}

func TestControllerDestroy(t *testing.T) {
	seedClusterState := func(t *testing.T, paths HostPaths) {
		t.Helper()
		require.NoError(t, EnsureHostDirs(paths, testIdentity(), nil, discardLogger()))
		writeFakeRawImage(t, paths.RootDiskPath())
		writeFakeRawImage(t, paths.LocalVolumeDiskPath("data"))
		require.NoError(t, os.WriteFile(paths.EFIVarsPath(), []byte("efi"), 0o600))
		for _, p := range []string{
			paths.K8sAPICAPath(),
			paths.IngressOpenPath(),
			paths.GuestKnownHostsPath(),
			paths.OperatorSSHKeyPath(),
			paths.OperatorSSHPubKeyPath(),
			paths.GuestHostKeyPath(),
			paths.GuestHostPubKeyPath(),
			filepath.Join(paths.StateDir, "wg-host.key"),
			filepath.Join(paths.StateDir, "wg-host.pub"),
			filepath.Join(paths.StateDir, "wg-guest.key"),
			filepath.Join(paths.StateDir, "wg-guest.pub"),
			paths.ConsoleLogPath(),
		} {
			require.NoError(t, os.WriteFile(p, []byte("secret"), 0o600))
		}
	}

	t.Run("normal destroy writes vm-inhibit before stopping, closes ingress, wipes all artifacts, then clears vm-inhibit", func(t *testing.T) {
		ctrl, _, cmdRunner, _ := setupTestController(t)
		seedClusterState(t, ctrl.Paths)
		wirePhaseACmdHandlers(t, ctrl.Paths, cmdRunner)

		var closeIngressCalled bool
		var inhibitedDuringClose bool
		ctrl.CloseIngress = func(context.Context) error {
			closeIngressCalled = true
			inhibitedDuringClose = pathExists(ctrl.Paths.VMInhibitPath())
			return nil
		}
		ctrl.HTTPClient = &fakeHTTPDoer{handler: func(*http.Request, string) (*http.Response, error) {
			return nil, unix.ECONNREFUSED
		}}

		require.NoError(t, ctrl.Destroy(context.Background(), DestroyOptions{Force: false}))
		assert.True(t, closeIngressCalled)
		assert.True(t, inhibitedDuringClose, "vm-inhibit must be written BEFORE stopping or closing ingress")

		for _, gone := range []string{
			ctrl.Paths.RootDiskPath(),
			ctrl.Paths.LocalVolumeDiskPath("data"),
			ctrl.Paths.EFIVarsPath(),
			ctrl.Paths.K8sAPICAPath(),
			ctrl.Paths.IngressOpenPath(),
			ctrl.Paths.GuestKnownHostsPath(),
			ctrl.Paths.OperatorSSHKeyPath(),
			ctrl.Paths.GuestHostKeyPath(),
			filepath.Join(ctrl.Paths.StateDir, "wg-host.key"),
			filepath.Join(ctrl.Paths.StateDir, "wg-host.pub"),
			filepath.Join(ctrl.Paths.StateDir, "wg-guest.key"),
			filepath.Join(ctrl.Paths.StateDir, "wg-guest.pub"),
			ctrl.Paths.VMInhibitPath(),
		} {
			assert.False(t, pathExists(gone), "expected %s to be wiped", gone)
		}
	})

	t.Run("destroy --force is 100% host-only, continues past launchctl unload failure, and kills hung vfkit", func(t *testing.T) {
		ctrl, _, cmdRunner, _ := setupTestController(t)
		seedClusterState(t, ctrl.Paths)
		// Force launchctl bootout to fail while print reports loaded, proving --force logs and continues.
		cmdRunner.handler = func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "bootout" {
				return []byte("busy"), errors.New("exit 1")
			}
			return []byte("state = running\n"), nil
		}

		ctrl.CloseIngress = func(context.Context) error {
			return errors.New("CloseIngress must NEVER be called under --force")
		}
		var pfClosed, killed bool
		ctrl.ReconcileClosedPF = func(context.Context) error {
			pfClosed = true
			assert.True(t, pathExists(ctrl.Paths.VMInhibitPath()))
			return nil
		}
		// Simulate broken ACPI socket and hung disks until KillVFKit runs.
		ctrl.HTTPClient = &fakeHTTPDoer{handler: func(*http.Request, string) (*http.Response, error) {
			return nil, errors.New("broken guest")
		}}
		ctrl.HasOpenDiskFDs = func(context.Context, []string) (bool, error) {
			return !killed, nil
		}
		ctrl.KillVFKit = func(context.Context) error {
			killed = true
			assert.True(t, pathExists(ctrl.Paths.VMInhibitPath()))
			return nil
		}

		require.NoError(t, ctrl.Destroy(context.Background(), DestroyOptions{
			Force:        true,
			StopTimeout:  time.Second,
			PollInterval: 500 * time.Millisecond,
		}))
		assert.True(t, pfClosed)
		assert.True(t, killed)
		assert.False(t, pathExists(ctrl.Paths.RootDiskPath()))
		assert.False(t, pathExists(ctrl.Paths.EFIVarsPath()))
		assert.False(t, pathExists(ctrl.Paths.VMInhibitPath()))
	})

	t.Run("destroy --quarantine-dir atomically moves disks and EFI into unique 0700 root-owned subdir on same APFS volume", func(t *testing.T) {
		ctrl, _, cmdRunner, _ := setupTestController(t)
		rec := &chownRecorder{}
		ctrl.Chown = rec.fn()
		seedClusterState(t, ctrl.Paths)
		wirePhaseACmdHandlers(t, ctrl.Paths, cmdRunner)

		quarantine := filepath.Join(filepath.Dir(ctrl.Paths.StateDir), "quarantine")
		require.NoError(t, ctrl.Destroy(context.Background(), DestroyOptions{
			Force:         true,
			QuarantineDir: quarantine,
		}))

		entries, err := os.ReadDir(quarantine)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		assert.True(t, strings.HasPrefix(entries[0].Name(), "quarantine-"))
		runDir := filepath.Join(quarantine, entries[0].Name())
		runInfo, err := os.Lstat(runDir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), runInfo.Mode().Perm())

		// Disks and EFI vars moved intact into unique quarantine subdir with root:wheel custody.
		for _, name := range []string{"root.img", "data.img", "efi-vars.bin"} {
			moved := filepath.Join(runDir, name)
			assert.True(t, pathExists(moved))
			call, ok := rec.lastFor(moved)
			require.True(t, ok)
			assert.Equal(t, 0, call.uid)
			assert.Equal(t, 0, call.gid)
		}
		// Originals removed from VMDir and keys/CA wiped, vm-inhibit cleared.
		assert.False(t, pathExists(ctrl.Paths.RootDiskPath()))
		assert.False(t, pathExists(ctrl.Paths.EFIVarsPath()))
		assert.False(t, pathExists(ctrl.Paths.K8sAPICAPath()))
		assert.False(t, pathExists(ctrl.Paths.GuestKnownHostsPath()))
		assert.False(t, pathExists(ctrl.Paths.VMInhibitPath()))
	})

	t.Run("destroy rejects cross-filesystem --quarantine-dir with EXDEV before mutating VM", func(t *testing.T) {
		ctrl, _, _, _ := setupTestController(t)
		seedClusterState(t, ctrl.Paths)
		quarantine := shortTempDir(t)

		ctrl.Stat = func(p string, st *unix.Stat_t) error {
			if strings.HasPrefix(p, quarantine) {
				st.Dev = 999
			} else {
				st.Dev = 1
			}
			return nil
		}

		err := ctrl.Destroy(context.Background(), DestroyOptions{
			Force:         true,
			QuarantineDir: quarantine,
		})
		require.ErrorIs(t, err, ErrCrossDeviceQuarantine)
		require.ErrorIs(t, err, unix.EXDEV)
		// Nothing mutated when pre-check rejects EXDEV!
		assert.True(t, pathExists(ctrl.Paths.RootDiskPath()))
		assert.False(t, pathExists(ctrl.Paths.VMInhibitPath()))
	})

	t.Run("destroy retains vm-inhibit on CloseIngress, ReconcileClosedPF, retirement, or disk-release failure", func(t *testing.T) {
		t.Run("invalid paths and symlink or file quarantine dir", func(t *testing.T) {
			ctrl, _, _, _ := setupTestController(t)
			seedClusterState(t, ctrl.Paths)

			bad := *ctrl
			bad.Paths.StateDir = "relative"
			require.Error(t, bad.Destroy(context.Background(), DestroyOptions{Force: true}))

			realDir := shortTempDir(t)
			linkDir := filepath.Join(shortTempDir(t), "link-q")
			require.NoError(t, os.Symlink(realDir, linkDir))
			require.Error(t, ctrl.Destroy(context.Background(), DestroyOptions{Force: true, QuarantineDir: linkDir}))

			regFile := filepath.Join(shortTempDir(t), "file-q")
			require.NoError(t, os.WriteFile(regFile, []byte("x"), 0o600))
			require.Error(t, ctrl.Destroy(context.Background(), DestroyOptions{Force: true, QuarantineDir: regFile}))

			// Rejects group/world-writable quarantine directory (0o777).
			origLstat := lstatPathFunc
			t.Cleanup(func() { lstatPathFunc = origLstat })
			writableDir := shortTempDir(t)
			lstatPathFunc = func(p string) (os.FileInfo, error) {
				if p == writableDir {
					return fakeFileInfo{mode: os.ModeDir | 0o777, uid: 0}, nil
				}
				return origLstat(p)
			}
			err := ctrl.Destroy(context.Background(), DestroyOptions{Force: true, QuarantineDir: writableDir})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "group or world writable")
		})

		t.Run("normal CloseIngress failure retains vm-inhibit", func(t *testing.T) {
			ctrl, _, cmdRunner, _ := setupTestController(t)
			seedClusterState(t, ctrl.Paths)
			wirePhaseACmdHandlers(t, ctrl.Paths, cmdRunner)
			ctrl.CloseIngress = func(context.Context) error { return errors.New("guest ssh down") }

			err := ctrl.Destroy(context.Background(), DestroyOptions{Force: false})
			require.Error(t, err)
			assert.True(t, pathExists(ctrl.Paths.VMInhibitPath()))
		})

		t.Run("destroy --force fails closed when ReconcileClosedPF is nil", func(t *testing.T) {
			ctrl, _, _, _ := setupTestController(t)
			seedClusterState(t, ctrl.Paths)
			ctrl.ReconcileClosedPF = nil

			err := ctrl.Destroy(context.Background(), DestroyOptions{Force: true})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "ReconcileClosedPF")
		})

		t.Run("ReconcileClosedPF failure retains vm-inhibit", func(t *testing.T) {
			ctrl, _, cmdRunner, _ := setupTestController(t)
			seedClusterState(t, ctrl.Paths)
			wirePhaseACmdHandlers(t, ctrl.Paths, cmdRunner)
			ctrl.ReconcileClosedPF = func(context.Context) error { return errors.New("pfctl failed") }

			err := ctrl.Destroy(context.Background(), DestroyOptions{Force: true})
			require.Error(t, err)
			assert.True(t, pathExists(ctrl.Paths.VMInhibitPath()))
		})

		t.Run("quarantine chown failure retains vm-inhibit", func(t *testing.T) {
			ctrl, _, cmdRunner, _ := setupTestController(t)
			seedClusterState(t, ctrl.Paths)
			wirePhaseACmdHandlers(t, ctrl.Paths, cmdRunner)

			quarantine := filepath.Join(filepath.Dir(ctrl.Paths.StateDir), "q-blocked")
			ctrl.Chown = func(string, int, int) error { return errors.New("chown denied") }

			err := ctrl.Destroy(context.Background(), DestroyOptions{Force: true, QuarantineDir: quarantine})
			require.Error(t, err)
			assert.True(t, pathExists(ctrl.Paths.VMInhibitPath()))
		})

		t.Run("held disk descriptors retain vm-inhibit", func(t *testing.T) {
			ctrl, _, cmdRunner, _ := setupTestController(t)
			seedClusterState(t, ctrl.Paths)
			wirePhaseACmdHandlers(t, ctrl.Paths, cmdRunner)

			ctrl.HasOpenDiskFDs = func(context.Context, []string) (bool, error) { return true, nil }
			ctrl.KillVFKit = func(context.Context) error { return nil }

			err := ctrl.Destroy(context.Background(), DestroyOptions{
				Force:        true,
				StopTimeout:  time.Second,
				PollInterval: 500 * time.Millisecond,
			})
			require.Error(t, err)
			assert.True(t, pathExists(ctrl.Paths.VMInhibitPath()), "vm-inhibit MUST remain when disks were not retired")
			assert.True(t, pathExists(ctrl.Paths.RootDiskPath()))
		})
	})
}
