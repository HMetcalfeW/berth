package vm

import (
	"context"
	"errors"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDefaultHostPathsAndAccessors(t *testing.T) {
	p := DefaultHostPaths()
	require.NoError(t, p.Validate())

	assert.Equal(t, "/var/db/berth/vm", p.VMDir())
	assert.Equal(t, "/var/db/berth/vm/root.img", p.RootDiskPath())
	assert.Equal(t, "/var/db/berth/vm/data.img", p.LocalVolumeDiskPath("data"))
	assert.Equal(t, "/var/db/berth/vm/efi-vars.bin", p.EFIVarsPath())
	assert.Equal(t, "/var/run/berth-phase-a/efi-vars.bin", p.PhaseAEFIVarsPath())
	assert.Equal(t, "/var/run/berth-phase-a/seed", p.PhaseASeedDir())
	assert.Equal(t, "/var/run/berth-phase-a/seed.iso", p.PhaseASeedISOPath())
	assert.Equal(t, "/var/run/berth-phase-a/console.log", p.PhaseAConsoleLogPath())
	assert.Equal(t, "/var/db/berth/vm/phase-a-failed.log", p.PhaseAFailedLogPath())
	assert.Equal(t, "/var/db/berth/vm/console.log", p.ConsoleLogPath())
	assert.Equal(t, "/var/db/berth/vm/vfkit.err.log", p.VFKitErrLogPath())
	assert.Equal(t, "/var/run/berth-vm/vfkit.sock", p.VFKitSocketPath())
	assert.Equal(t, "/var/db/berth/cluster-spec.json", p.ClusterSpecPath())
	assert.Equal(t, "/var/db/berth/vm-inhibit", p.VMInhibitPath())
	assert.Equal(t, "/var/db/berth/ingress.open", p.IngressOpenPath())
	assert.Equal(t, "/var/db/berth/k8s-api-ca.pem", p.K8sAPICAPath())
	assert.Equal(t, "/var/db/berth/guest_known_hosts", p.GuestKnownHostsPath())
	assert.Equal(t, "/var/db/berth/berth-op_ed25519", p.OperatorSSHKeyPath())
	assert.Equal(t, "/var/db/berth/berth-op_ed25519.pub", p.OperatorSSHPubKeyPath())
	assert.Equal(t, "/var/db/berth/guest_host_ed25519", p.GuestHostKeyPath())
	assert.Equal(t, "/var/db/berth/guest_host_ed25519.pub", p.GuestHostPubKeyPath())
	assert.Equal(t, "/var/run/berth-root/stop-requested", p.StopRequestedPath())
	assert.Equal(t, "/Library/LaunchDaemons/io.berth.vm.plist", p.PlistPath(ServiceLabelVM))
}

func TestHostPathsValidate(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*HostPaths)
		wantErr string
	}{
		{name: "valid default", mutate: func(*HostPaths) {}},
		{name: "relative state dir", mutate: func(p *HostPaths) { p.StateDir = "var/db/berth" }, wantErr: "clean absolute path"},
		{name: "uncleaned path", mutate: func(p *HostPaths) { p.VMRunDir = "/var/run/../berth-vm" }, wantErr: "clean absolute path"},
		{name: "empty binary", mutate: func(p *HostPaths) { p.BerthBinary = "" }, wantErr: "clean absolute path"},
		{name: "control char", mutate: func(p *HostPaths) { p.PhaseADir = "/var/run/berth\nphase-a" }, wantErr: "control characters"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := DefaultHostPaths()
			tc.mutate(&p)
			err := p.Validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestEnsureHostDirs(t *testing.T) {
	t.Run("creates exact custody layout", func(t *testing.T) {
		paths := testHostPaths(t)
		ids := testIdentity()
		rec := &chownRecorder{}

		require.NoError(t, EnsureHostDirs(paths, ids, rec.fn(), discardLogger()))

		checkMode := func(p string, want os.FileMode, wantUID, wantGID int) {
			t.Helper()
			info, err := os.Lstat(p)
			require.NoError(t, err)
			assert.True(t, info.IsDir())
			assert.Equal(t, want, info.Mode().Perm())
			call, ok := rec.lastFor(p)
			require.True(t, ok, "expected chown call for %s", p)
			assert.Equal(t, wantUID, call.uid)
			assert.Equal(t, wantGID, call.gid)
		}

		checkMode(paths.StateDir, 0o710, 0, 499)
		checkMode(paths.VMDir(), 0o750, 0, 499)
		checkMode(paths.RootRunDir, 0o700, 0, 0)
		checkMode(paths.VMRunDir, 0o700, 499, 0)
		// Phase A dir is ephemeral and must not be pre-created by EnsureHostDirs.
		_, err := os.Lstat(paths.PhaseADir)
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("rejects symlinked directory", func(t *testing.T) {
		paths := testHostPaths(t)
		target := shortTempDir(t)
		require.NoError(t, os.Symlink(target, paths.StateDir))

		err := EnsureHostDirs(paths, testIdentity(), nil, discardLogger())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "real directory")
	})

	t.Run("rejects regular file at directory path", func(t *testing.T) {
		paths := testHostPaths(t)
		require.NoError(t, os.WriteFile(paths.RootRunDir, []byte("nope"), 0o600))

		err := EnsureHostDirs(paths, testIdentity(), nil, discardLogger())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "real directory")
	})

	t.Run("propagates chown failure", func(t *testing.T) {
		paths := testHostPaths(t)
		rec := &chownRecorder{errOn: map[string]error{paths.VMDir(): errors.New("eperm")}}

		err := EnsureHostDirs(paths, testIdentity(), rec.fn(), discardLogger())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "eperm")
	})
}

func TestPrepareAndCleanupPhaseADir(t *testing.T) {
	paths := testHostPaths(t)
	rec := &chownRecorder{}

	require.NoError(t, PreparePhaseADir(paths, testIdentity(), rec.fn()))
	info, err := os.Lstat(paths.PhaseADir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	seedInfo, err := os.Lstat(paths.PhaseASeedDir())
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), seedInfo.Mode().Perm())

	call, ok := rec.lastFor(paths.PhaseADir)
	require.True(t, ok)
	assert.Equal(t, 499, call.uid)
	assert.Equal(t, 0, call.gid)

	require.NoError(t, CleanupPhaseADir(paths))
	_, err = os.Lstat(paths.PhaseADir)
	require.ErrorIs(t, err, os.ErrNotExist)

	t.Run("refuses invalid paths, non-berth-phase-a basenames, and propagates chown errors", func(t *testing.T) {
		bad := paths
		bad.PhaseADir = "/"
		require.Error(t, CleanupPhaseADir(bad))
		bad.PhaseADir = filepath.Join(shortTempDir(t), "arbitrary-dir")
		require.Error(t, CleanupPhaseADir(bad))
		bad.PhaseADir = "relative/berth-phase-a"
		require.Error(t, CleanupPhaseADir(bad))
		require.Error(t, PreparePhaseADir(bad, testIdentity(), nil))

		failChown := &chownRecorder{errOn: map[string]error{paths.PhaseADir: errors.New("denied")}}
		require.Error(t, PreparePhaseADir(paths, testIdentity(), failChown.fn()))
	})
}

func TestCheckFreeSpace(t *testing.T) {
	existing := shortTempDir(t)
	missingChild := filepath.Join(existing, "nonexistent", "nested")

	cases := []struct {
		name      string
		path      string
		minBytes  uint64
		statfs    StatfsFunc
		wantAvail uint64
		wantErr   error
	}{
		{
			name:     "sufficient space",
			path:     existing,
			minBytes: MinFreeSpaceBytes,
			statfs: func(_ string, st *unix.Statfs_t) error {
				st.Bsize = 4096
				st.Bavail = (40 << 30) / 4096
				return nil
			},
			wantAvail: 40 << 30,
		},
		{
			name:     "resolves nearest existing ancestor",
			path:     missingChild,
			minBytes: MinFreeSpaceBytes,
			statfs: func(target string, st *unix.Statfs_t) error {
				assert.Equal(t, existing, target)
				st.Bsize = 4096
				st.Bavail = (35 << 30) / 4096
				return nil
			},
			wantAvail: 35 << 30,
		},
		{
			name:     "below 30 GiB threshold",
			path:     existing,
			minBytes: MinFreeSpaceBytes,
			statfs: func(_ string, st *unix.Statfs_t) error {
				st.Bsize = 4096
				st.Bavail = (29 << 30) / 4096
				return nil
			},
			wantAvail: 29 << 30,
			wantErr:   ErrInsufficientFreeSpace,
		},
		{
			name:     "clamps multiplication overflow",
			path:     existing,
			minBytes: MinFreeSpaceBytes,
			statfs: func(_ string, st *unix.Statfs_t) error {
				st.Bsize = 4096
				st.Bavail = math.MaxUint64
				return nil
			},
			wantAvail: math.MaxUint64,
		},
		{
			name:     "zero block size errors",
			path:     existing,
			minBytes: MinFreeSpaceBytes,
			statfs: func(_ string, st *unix.Statfs_t) error {
				st.Bsize = 0
				return nil
			},
			wantErr: errors.New("zero block size"),
		},
		{
			name:     "statfs syscall error",
			path:     existing,
			minBytes: MinFreeSpaceBytes,
			statfs: func(_ string, _ *unix.Statfs_t) error {
				return unix.EIO
			},
			wantErr: unix.EIO,
		},
		{
			name:     "relative path rejected",
			path:     "relative/path",
			minBytes: MinFreeSpaceBytes,
			wantErr:  errors.New("clean absolute path"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			avail, err := CheckFreeSpace(tc.path, tc.minBytes, tc.statfs)
			if tc.wantErr == nil {
				require.NoError(t, err)
				assert.Equal(t, tc.wantAvail, avail)
				return
			}
			require.Error(t, err)
			if errors.Is(tc.wantErr, ErrInsufficientFreeSpace) || errors.Is(tc.wantErr, unix.EIO) {
				require.ErrorIs(t, err, tc.wantErr)
			} else {
				assert.Contains(t, err.Error(), tc.wantErr.Error())
			}
		})
	}

	t.Run("real unix.Statfs smoke check", func(t *testing.T) {
		avail, err := CheckFreeSpace(existing, 1, nil)
		require.NoError(t, err)
		assert.Positive(t, avail)
	})
}

func TestEnsureServiceUser(t *testing.T) {
	t.Run("returns existing identity from lookup without invoking dscl", func(t *testing.T) {
		runner := &fakeCmdRunner{}
		lookup := func(u, g string) (uint32, uint32, error) {
			assert.Equal(t, DefaultServiceUser, u)
			assert.Equal(t, DefaultServiceGroup, g)
			return 491, 492, nil
		}
		uid, gid, err := EnsureServiceUser(context.Background(), runner, lookup, discardLogger())
		require.NoError(t, err)
		assert.Equal(t, uint32(491), uid)
		assert.Equal(t, uint32(492), gid)
		assert.Empty(t, runner.recorded())
	})

	t.Run("provisions missing group and user avoiding occupied IDs", func(t *testing.T) {
		runner := &fakeCmdRunner{
			handler: func(_ context.Context, name string, args ...string) ([]byte, error) {
				require.Equal(t, dsclPath, name)
				joined := strings.Join(args, " ")
				switch joined {
				case ". -read /Groups/_berth PrimaryGroupID":
					return nil, errors.New("not found")
				case ". -list /Groups PrimaryGroupID":
					return []byte("staff 20\n_taken 499\n"), nil
				case ". -read /Users/_berth UniqueID":
					return nil, errors.New("not found")
				case ". -list /Users UniqueID":
					return []byte("_other 498\n"), nil
				default:
					return nil, nil
				}
			},
		}
		lookupFail := func(string, string) (uint32, uint32, error) { return 0, 0, errors.New("missing") }

		uid, gid, err := EnsureServiceUser(context.Background(), runner, lookupFail, discardLogger())
		require.NoError(t, err)
		assert.Equal(t, uint32(498), gid)
		assert.Equal(t, uint32(497), uid)

		var sawShell, sawHome, sawPass bool
		for _, c := range runner.recorded() {
			joined := strings.Join(c.args, " ")
			if strings.Contains(joined, "UserShell /usr/bin/false") {
				sawShell = true
			}
			if strings.Contains(joined, "NFSHomeDirectory /var/empty") {
				sawHome = true
			}
			if strings.Contains(joined, "Password *") {
				sawPass = true
			}
		}
		assert.True(t, sawShell)
		assert.True(t, sawHome)
		assert.True(t, sawPass)
	})

	t.Run("reuses existing dscl group and user", func(t *testing.T) {
		runner := &fakeCmdRunner{
			handler: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				joined := strings.Join(args, " ")
				switch joined {
				case ". -read /Groups/_berth PrimaryGroupID":
					return []byte("PrimaryGroupID: 480\n"), nil
				case ". -read /Users/_berth UniqueID":
					return []byte("UniqueID: 481\n"), nil
				default:
					return nil, errors.New("unexpected dscl call: " + joined)
				}
			},
		}
		uid, gid, err := EnsureServiceUser(context.Background(), runner, nil, discardLogger())
		require.NoError(t, err)
		assert.Equal(t, uint32(481), uid)
		assert.Equal(t, uint32(480), gid)
	})

	t.Run("errors when runner nil and lookup missing", func(t *testing.T) {
		_, _, err := EnsureServiceUser(context.Background(), nil, nil, discardLogger())
		require.Error(t, err)
	})

	t.Run("pickFreeSystemID falls back above start when lower range is exhausted", func(t *testing.T) {
		used := make(map[uint32]struct{})
		for id := uint32(minSystemID); id <= 450; id++ {
			used[id] = struct{}{}
		}
		got, err := pickFreeSystemID(used, 450)
		require.NoError(t, err)
		assert.Equal(t, uint32(maxSystemID), got)

		for id := uint32(minSystemID); id <= maxSystemID; id++ {
			used[id] = struct{}{}
		}
		_, err = pickFreeSystemID(used, 450)
		require.Error(t, err)
	})

	t.Run("errors when dscl list fails", func(t *testing.T) {
		runner := &fakeCmdRunner{
			handler: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return []byte("dscl error"), errors.New("exit 1")
			},
		}
		_, _, err := EnsureServiceUser(context.Background(), runner, nil, discardLogger())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "list macOS group IDs")
	})
}

func TestDefaultLookupIdentityAndRuntimePrimitives(t *testing.T) {
	t.Run("DefaultLookupIdentity resolves current user and wheel group", func(t *testing.T) {
		cur, err := user.Current()
		require.NoError(t, err)
		uid, gid, err := DefaultLookupIdentity(cur.Username, DefaultWheelGroup)
		require.NoError(t, err)
		assert.Equal(t, cur.Uid, stringInt(uid))
		assert.Equal(t, uint32(0), gid)

		_, _, err = DefaultLookupIdentity("nonexistent_berth_test_user_xyz", DefaultWheelGroup)
		require.Error(t, err)
		_, _, err = DefaultLookupIdentity(cur.Username, "nonexistent_berth_test_group_xyz")
		require.Error(t, err)
	})

	t.Run("RealClock Now and Sleep", func(t *testing.T) {
		clk := RealClock{}
		assert.False(t, clk.Now().IsZero())
		require.NoError(t, clk.Sleep(context.Background(), 0))
		require.NoError(t, clk.Sleep(context.Background(), time.Millisecond))

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		require.ErrorIs(t, clk.Sleep(ctx, time.Second), context.Canceled)
	})

	t.Run("ExecCmdRunner runs host binaries", func(t *testing.T) {
		runner := ExecCmdRunner{}
		out, err := runner.Run(context.Background(), "/bin/echo", "berth-ok")
		require.NoError(t, err)
		assert.Equal(t, "berth-ok\n", string(out))

		_, err = runner.Run(context.Background(), "/usr/bin/false")
		require.Error(t, err)
	})
}

func stringInt(v uint32) string {
	return os.Expand("${v}", func(string) string { return "" }) + func() string {
		if v == 0 {
			return "0"
		}
		var digits []byte
		for n := v; n > 0; n /= 10 {
			digits = append([]byte{byte('0' + n%10)}, digits...)
		}
		return string(digits)
	}()
}
