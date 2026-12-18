package vm

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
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

func TestVFKitArgs(t *testing.T) {
	paths := testHostPaths(t)
	spec := testClusterSpec(t)
	spec.Kubernetes.LocalVolumes = append(spec.Kubernetes.LocalVolumes, config.LocalVolumeSpec{
		Name:         "cache",
		SizeGiB:      4,
		MountOptions: []string{"nodev", "nosuid", "noexec"},
		MountPath:    "/var/lib/berth/volumes/cache",
	})
	require.NoError(t, spec.Validate())

	t.Run("Phase A uses efi ,create, single NIC, all disks, seed ISO, and zero mounts", func(t *testing.T) {
		args, err := VFKitArgs(spec, paths, true, paths.PhaseASeedISOPath(), "")
		require.NoError(t, err)
		joined := strings.Join(args, " ")

		assert.Contains(t, joined, "--cpus 6")
		assert.Contains(t, joined, "--memory 10240")
		assert.Contains(t, joined, "--bootloader efi,variable-store="+paths.PhaseAEFIVarsPath()+",create")
		assert.Contains(t, joined, "--device virtio-blk,path="+paths.RootDiskPath()+",deviceId=berth-root")
		assert.Contains(t, joined, "--device virtio-blk,path="+paths.LocalVolumeDiskPath("data")+",deviceId=berth-vol-0")
		assert.Contains(t, joined, "--device virtio-blk,path="+paths.LocalVolumeDiskPath("cache")+",deviceId=berth-vol-1")
		assert.Contains(t, joined, "--device virtio-blk,path="+paths.PhaseASeedISOPath()+",readonly,deviceId=berth-seed")
		assert.NotContains(t, joined, "read-only")
		assert.Contains(t, joined, "--device virtio-net,nat,mac="+spec.VM.MACAddress)
		assert.Contains(t, joined, "--device virtio-serial,logFilePath="+paths.PhaseAConsoleLogPath())
		assert.Contains(t, joined, "--device virtio-rng")
		assert.Contains(t, joined, "--restful-uri unix://"+paths.VFKitSocketPath())

		// Hard invariants: single NIC, never --nested, never host VirtioFS mounts.
		assert.Equal(t, 1, strings.Count(joined, "virtio-net"))
		assert.NotContains(t, joined, "--nested")
		assert.NotContains(t, joined, "virtio-fs")
		assert.NotContains(t, joined, "rosetta")
	})

	t.Run("Phase B omits ,create and seed ISO while keeping single NIC and all disks", func(t *testing.T) {
		args, err := VFKitArgs(spec, paths, false, "", "")
		require.NoError(t, err)
		joined := strings.Join(args, " ")

		assert.Contains(t, joined, "--bootloader efi,variable-store="+paths.EFIVarsPath())
		assert.NotContains(t, joined, ",create")
		assert.NotContains(t, joined, "seed.iso")
		assert.Contains(t, joined, "--device virtio-blk,path="+paths.RootDiskPath()+",deviceId=berth-root")
		assert.Contains(t, joined, "--device virtio-blk,path="+paths.LocalVolumeDiskPath("data")+",deviceId=berth-vol-0")
		assert.Contains(t, joined, "--device virtio-blk,path="+paths.LocalVolumeDiskPath("cache")+",deviceId=berth-vol-1")
		assert.Contains(t, joined, "--device virtio-net,nat,mac="+spec.VM.MACAddress)
		assert.Contains(t, joined, "--device virtio-serial,logFilePath="+paths.ConsoleLogPath())
		assert.Contains(t, joined, "--restful-uri unix://"+paths.VFKitSocketPath())
		assert.Equal(t, 1, strings.Count(joined, "virtio-net"))
		assert.NotContains(t, joined, "--nested")
		assert.NotContains(t, joined, "virtio-fs")
	})

	t.Run("negative validation cases", func(t *testing.T) {
		_, err := VFKitArgs(nil, paths, false, "", "")
		require.Error(t, err)

		badSpec := *spec
		badSpec.VM.CPUs = 0
		_, err = VFKitArgs(&badSpec, paths, false, "", "")
		require.Error(t, err)

		// Phase A requires seed ISO.
		_, err = VFKitArgs(spec, paths, true, "", "")
		require.Error(t, err)

		// Phase B forbids seed ISO.
		_, err = VFKitArgs(spec, paths, false, paths.PhaseASeedISOPath(), "")
		require.Error(t, err)

		// Comma in paths rejected because vfkit splits options on commas.
		commaPaths := paths
		commaPaths.StateDir = filepath.Join(shortTempDir(t), "bad,dir")
		_, err = VFKitArgs(spec, commaPaths, false, "", "")
		require.Error(t, err)
	})
}

func createTestUnixSocket(t *testing.T, sock string) {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", sock)
	require.NoError(t, err)
	unixLn, ok := ln.(*net.UnixListener)
	require.True(t, ok)
	unixLn.SetUnlinkOnClose(false)
	require.NoError(t, unixLn.Close())
	info, err := os.Lstat(sock)
	require.NoError(t, err)
	require.Equal(t, os.ModeSocket, info.Mode()&os.ModeType)
}

func TestRemoveStaleSocket(t *testing.T) {
	t.Run("non-existent path is a no-op", func(t *testing.T) {
		dir := shortTempDir(t)
		require.NoError(t, RemoveStaleSocket(filepath.Join(dir, "vfkit.sock")))
	})

	t.Run("unlinks genuinely stale unix socket", func(t *testing.T) {
		dir := shortTempDir(t)
		sock := filepath.Join(dir, "vfkit.sock")
		createTestUnixSocket(t, sock)

		staleProbe := func(context.Context, string) error { return unix.ECONNREFUSED }
		require.NoError(t, RemoveStaleSocketWithProbe(sock, staleProbe))
		_, err := os.Lstat(sock)
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("refuses to unlink active unix listener", func(t *testing.T) {
		dir := shortTempDir(t)
		sock := filepath.Join(dir, "vfkit.sock")
		createTestUnixSocket(t, sock)

		activeProbe := func(context.Context, string) error { return nil }
		err := RemoveStaleSocketWithProbe(sock, activeProbe)
		require.ErrorIs(t, err, ErrSocketActive)
		_, statErr := os.Lstat(sock)
		require.NoError(t, statErr)
	})

	t.Run("refuses to unlink on unexpected probe error", func(t *testing.T) {
		dir := shortTempDir(t)
		sock := filepath.Join(dir, "vfkit.sock")
		createTestUnixSocket(t, sock)

		errProbe := func(context.Context, string) error { return unix.EACCES }
		err := RemoveStaleSocketWithProbe(sock, errProbe)
		require.ErrorIs(t, err, unix.EACCES)
		assert.True(t, pathExists(sock))
	})

	t.Run("rejects regular file and symlink without unlinking", func(t *testing.T) {
		dir := shortTempDir(t)
		reg := filepath.Join(dir, "regular")
		require.NoError(t, os.WriteFile(reg, []byte("precious"), 0o600))
		require.ErrorIs(t, RemoveStaleSocket(reg), ErrSocketNotUnix)
		assert.True(t, pathExists(reg))

		link := filepath.Join(dir, "symlink")
		require.NoError(t, os.Symlink(reg, link))
		require.ErrorIs(t, RemoveStaleSocket(link), ErrSocketNotUnix)
		assert.True(t, pathExists(link))
		assert.True(t, pathExists(reg))

		require.Error(t, RemoveStaleSocket("relative.sock"))
	})
}

func TestRequestACPIStop(t *testing.T) {
	t.Run("sends POST /vm/state Stop JSON payload", func(t *testing.T) {
		var gotMethod, gotURL, gotCT, gotBody string
		doer := &fakeHTTPDoer{
			handler: func(req *http.Request, body string) (*http.Response, error) {
				gotMethod = req.Method
				gotURL = req.URL.String()
				gotCT = req.Header.Get("Content-Type")
				gotBody = body
				return &http.Response{
					StatusCode: http.StatusAccepted,
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			},
		}

		require.NoError(t, RequestACPIStop(context.Background(), "/ignored", doer))
		assert.Equal(t, http.MethodPost, gotMethod)
		assert.Equal(t, vfkitStopEndpoint, gotURL)
		assert.Equal(t, "application/json", gotCT)
		assert.JSONEq(t, `{"state":"Stop"}`, gotBody)
	})

	t.Run("default unix client verifies S_IFSOCK, disables proxy, and rejects redirects", func(t *testing.T) {
		dir := shortTempDir(t)
		reg := filepath.Join(dir, "not-a-sock")
		require.NoError(t, os.WriteFile(reg, []byte("x"), 0o600))
		require.ErrorIs(t, RequestACPIStop(context.Background(), reg, nil), ErrSocketNotUnix)

		link := filepath.Join(dir, "link-sock")
		require.NoError(t, os.Symlink(reg, link))
		require.ErrorIs(t, RequestACPIStop(context.Background(), link, nil), ErrSocketNotUnix)
		require.Error(t, RequestACPIStop(context.Background(), "relative.sock", nil))

		sock := filepath.Join(dir, "vfkit.sock")
		createTestUnixSocket(t, sock)
		client := newUnixHTTPClient(sock)
		tr, ok := client.Transport.(*http.Transport)
		require.True(t, ok)
		assert.Nil(t, tr.Proxy)
		assert.True(t, tr.DisableKeepAlives)
		require.Error(t, client.CheckRedirect(nil, nil))

		// Attempt against stale socket exercises default client construction and dial error path.
		require.Error(t, RequestACPIStop(context.Background(), sock, nil))
	})

	t.Run("surfaces HTTP error status and transport errors", func(t *testing.T) {
		errDoer := &fakeHTTPDoer{
			handler: func(*http.Request, string) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Body:       io.NopCloser(strings.NewReader("hypervisor busy")),
				}, nil
			},
		}
		err := RequestACPIStop(context.Background(), "/ignored", errDoer)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "500")
		assert.Contains(t, err.Error(), "hypervisor busy")

		failDoer := &fakeHTTPDoer{
			handler: func(*http.Request, string) (*http.Response, error) {
				return nil, errors.New("socket broken")
			},
		}
		require.Error(t, RequestACPIStop(context.Background(), "/ignored", failDoer))
	})
}

func TestRunVFKitAndExecProcessRunner(t *testing.T) {
	paths := testHostPaths(t)
	spec := testClusterSpec(t)
	require.NoError(t, EnsureHostDirs(paths, testIdentity(), nil, discardLogger()))

	vfkitBin := filepath.Join(shortTempDir(t), "vfkit")
	spec.VM.VFKitPath = vfkitBin
	spec.VM.VFKitSHA256 = writeFakeBinary(t, vfkitBin, []byte("fake-vfkit-v0.6.1"))

	writeFakeRawImage(t, paths.RootDiskPath())
	writeFakeRawImage(t, paths.LocalVolumeDiskPath("data"))
	require.NoError(t, os.WriteFile(paths.EFIVarsPath(), []byte("nvram"), 0o600))

	t.Run("starts Phase B vfkit with Credential and verified SHA-256", func(t *testing.T) {
		pr := &fakeProcessRunner{
			handler: func(_ context.Context, _ ProcessSpec) (RunningProcess, error) {
				p := newFakeProcess(4242)
				p.exit(nil)
				return p, nil
			},
		}
		cred := CredentialFor(499, 499)
		proc, err := RunVFKit(context.Background(), pr, spec, paths, RunVFKitOptions{
			PhaseA:     false,
			Credential: cred,
		})
		require.NoError(t, err)
		assert.Equal(t, 4242, proc.PID())
		specs := pr.recorded()
		require.Len(t, specs, 1)
		assert.Equal(t, cred, specs[0].Credential)
		assert.Equal(t, vfkitBin, specs[0].Path)
	})

	t.Run("negative preconditions", func(t *testing.T) {
		pr := &fakeProcessRunner{}
		_, err := RunVFKit(context.Background(), nil, spec, paths, RunVFKitOptions{})
		require.Error(t, err)

		badSHA := *spec
		badSHA.VM.VFKitSHA256 = strings.Repeat("f", 64)
		_, err = RunVFKit(context.Background(), pr, &badSHA, paths, RunVFKitOptions{})
		require.Error(t, err)

		// Missing EFI vars fails closed in Phase B.
		require.NoError(t, os.Remove(paths.EFIVarsPath()))
		_, err = RunVFKit(context.Background(), pr, spec, paths, RunVFKitOptions{})
		require.Error(t, err)
	})

	t.Run("ExecProcessRunner executes, signals, and kills real subprocesses", func(t *testing.T) {
		var out strings.Builder
		runner := ExecProcessRunner{}
		proc, err := runner.Start(context.Background(), ProcessSpec{
			Path:   "/bin/echo",
			Args:   []string{"hello-vm"},
			Stdout: &out,
		})
		require.NoError(t, err)
		assert.Positive(t, proc.PID())
		require.NoError(t, proc.Wait())
		assert.Equal(t, "hello-vm\n", out.String())

		var envOut strings.Builder
		t.Setenv("BERTH_SHOULD_NOT_LEAK", "secret-val")
		envProc, err := runner.Start(context.Background(), ProcessSpec{
			Path:   "/usr/bin/env",
			Stdout: &envOut,
		})
		require.NoError(t, err)
		require.NoError(t, envProc.Wait())
		assert.Equal(t, "PATH=/usr/bin:/bin\n", envOut.String())

		// Pre-canceled context refuses to spawn; post-start cancel does NOT auto-SIGKILL child.
		canceledCtx, cancelNow := context.WithCancel(context.Background())
		cancelNow()
		_, err = runner.Start(canceledCtx, ProcessSpec{Path: "/bin/echo", Args: []string{"nope"}})
		require.ErrorIs(t, err, context.Canceled)

		liveCtx, cancelLive := context.WithCancel(context.Background())
		sleeper, err := runner.Start(liveCtx, ProcessSpec{
			Path: "/bin/sleep",
			Args: []string{"30"},
		})
		require.NoError(t, err)
		cancelLive()
		require.NoError(t, sleeper.Signal(unix.SIGTERM))
		require.Error(t, sleeper.Wait())

		sleeper2, err := runner.Start(context.Background(), ProcessSpec{
			Path: "/bin/sleep",
			Args: []string{"30"},
		})
		require.NoError(t, err)
		require.NoError(t, sleeper2.Kill())
		require.Error(t, sleeper2.Wait())

		_, err = runner.Start(context.Background(), ProcessSpec{Path: "relative-bin"})
		require.Error(t, err)

		unstarted := &execRunningProcess{cmd: &exec.Cmd{}}
		assert.Equal(t, 0, unstarted.PID())
		require.Error(t, unstarted.Signal(unix.SIGTERM))
		require.Error(t, unstarted.Kill())
	})
}

func TestSupervisorRun(t *testing.T) {
	setupSupervisor := func(t *testing.T) (*Supervisor, HostPaths, *fakeProcessRunner, *fakeHTTPDoer, *fakeClock) {
		t.Helper()
		paths := testHostPaths(t)
		spec := testClusterSpec(t)
		require.NoError(t, EnsureHostDirs(paths, testIdentity(), nil, discardLogger()))
		spec.VM.VFKitPath = filepath.Join(shortTempDir(t), "vfkit")
		spec.VM.VFKitSHA256 = writeFakeBinary(t, spec.VM.VFKitPath, []byte("vfkit"))
		writeFakeRawImage(t, paths.RootDiskPath())
		writeFakeRawImage(t, paths.LocalVolumeDiskPath("data"))
		require.NoError(t, os.WriteFile(paths.EFIVarsPath(), []byte("nvram"), 0o600))

		pr := &fakeProcessRunner{}
		httpDoer := &fakeHTTPDoer{}
		clk := newFakeClock()
		sup := &Supervisor{
			Paths:               paths,
			Spec:                spec,
			Identity:            testIdentity(),
			DropPrivileges:      true,
			ProcessRunner:       pr,
			HTTPClient:          httpDoer,
			Clock:               clk,
			PFReady:             func(context.Context, bool) error { return nil },
			PFReadyTimeout:      2 * time.Second,
			PFReadyPollInterval: 100 * time.Millisecond,
			ShutdownTimeout:     2 * time.Second,
			InitialBackoff:      100 * time.Millisecond,
			MaxBackoff:          500 * time.Millisecond,
			HealthyRunThreshold: 10 * time.Second,
			Logger:              discardLogger(),
		}
		return sup, paths, pr, httpDoer, clk
	}

	t.Run("exits cleanly without spawning when vm-inhibit exists", func(t *testing.T) {
		sup, paths, pr, _, _ := setupSupervisor(t)
		require.NoError(t, os.WriteFile(paths.VMInhibitPath(), []byte("1"), 0o600))

		require.NoError(t, sup.Run(context.Background()))
		assert.Empty(t, pr.recorded())
	})

	t.Run("exits cleanly without spawning when stop-requested exists", func(t *testing.T) {
		sup, paths, pr, _, _ := setupSupervisor(t)
		require.NoError(t, os.WriteFile(paths.StopRequestedPath(), []byte("1"), 0o600))

		require.NoError(t, sup.Run(context.Background()))
		assert.Empty(t, pr.recorded())
	})

	t.Run("fails closed when PFReady nil or times out", func(t *testing.T) {
		sup, _, pr, _, _ := setupSupervisor(t)
		sup.PFReady = nil
		require.ErrorIs(t, sup.Run(context.Background()), ErrPFNotReady)
		assert.Empty(t, pr.recorded())

		sup.PFReady = func(_ context.Context, strict bool) error {
			assert.False(t, strict, "vm-exec accepts pre-lease OR active-lease PF rules")
			return errors.New("pf disabled")
		}
		require.ErrorIs(t, sup.Run(context.Background()), ErrPFNotReady)
		assert.Empty(t, pr.recorded())
	})

	t.Run("waits for delayed PFReady then exits cleanly on stop-requested after child exit", func(t *testing.T) {
		sup, paths, pr, _, _ := setupSupervisor(t)
		var pfCalls atomic.Int32
		sup.PFReady = func(context.Context, bool) error {
			if pfCalls.Add(1) < 3 {
				return errors.New("warming up")
			}
			return nil
		}
		pr.handler = func(_ context.Context, spec ProcessSpec) (RunningProcess, error) {
			require.NotNil(t, spec.Credential)
			assert.Equal(t, uint32(499), spec.Credential.Uid)
			p := newFakeProcess(101)
			require.NoError(t, os.WriteFile(paths.StopRequestedPath(), []byte("stop"), 0o600))
			p.exit(nil)
			return p, nil
		}

		require.NoError(t, sup.Run(context.Background()))
		assert.Equal(t, int32(3), pfCalls.Load())
		assert.Len(t, pr.recorded(), 1)
	})

	t.Run("restarts unexpected crashes with bounded exponential backoff, resets count after healthy run, and respects MaxRestarts", func(t *testing.T) {
		sup, _, pr, _, clk := setupSupervisor(t)
		sup.MaxRestarts = 3
		var attempt atomic.Int32
		pr.handler = func(_ context.Context, _ ProcessSpec) (RunningProcess, error) {
			n := attempt.Add(1)
			if n == 2 {
				// Simulate a long healthy run to trigger both backoff AND restart-counter reset.
				clk.advance(20 * time.Second)
			}
			p := newFakeProcess(int(200 + n))
			p.exit(errors.New("guest panic"))
			return p, nil
		}

		err := sup.Run(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeded max restarts")
		// Attempt 1 (restarts=1), attempt 2 healthy (reset -> restarts=1), attempt 3 (restarts=2), attempt 4 (restarts=3 -> stop).
		assert.Len(t, pr.recorded(), 4)
	})

	t.Run("SIGTERM triggers graceful ACPI stop without respawning", func(t *testing.T) {
		sup, _, pr, httpDoer, _ := setupSupervisor(t)
		sup.Clock = RealClock{}
		sigCh := make(chan os.Signal, 1)
		sup.Signals = sigCh

		proc := newFakeProcess(301)
		httpDoer.handler = func(_ *http.Request, body string) (*http.Response, error) {
			assert.JSONEq(t, `{"state":"Stop"}`, body)
			proc.exit(nil)
			return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		pr.handler = func(_ context.Context, _ ProcessSpec) (RunningProcess, error) {
			sigCh <- unix.SIGTERM
			return proc, nil
		}

		require.NoError(t, sup.Run(context.Background()))
		assert.Equal(t, 1, httpDoer.count())
		assert.False(t, proc.wasKilled())
		assert.Len(t, pr.recorded(), 1)
	})

	t.Run("SIGTERM escalates to SIGTERM then SIGKILL when ACPI stop fails and child hangs", func(t *testing.T) {
		sup, _, pr, httpDoer, _ := setupSupervisor(t)
		sigCh := make(chan os.Signal, 1)
		sup.Signals = sigCh

		proc := newFakeProcess(302)
		proc.onKill = func() { proc.exit(errors.New("killed")) }
		httpDoer.handler = func(*http.Request, string) (*http.Response, error) {
			return nil, errors.New("socket unreachable")
		}
		pr.handler = func(_ context.Context, _ ProcessSpec) (RunningProcess, error) {
			sigCh <- unix.SIGTERM
			return proc, nil
		}

		require.NoError(t, sup.Run(context.Background()))
		assert.Contains(t, proc.receivedSignals(), unix.SIGTERM)
		assert.True(t, proc.wasKilled())
	})

	t.Run("context cancel stops running supervisor cleanly", func(t *testing.T) {
		sup, _, pr, httpDoer, _ := setupSupervisor(t)
		sup.Clock = RealClock{}
		ctx, cancel := context.WithCancel(context.Background())

		proc := newFakeProcess(303)
		httpDoer.handler = func(*http.Request, string) (*http.Response, error) {
			proc.exit(nil)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		pr.handler = func(_ context.Context, _ ProcessSpec) (RunningProcess, error) {
			cancel()
			return proc, nil
		}

		require.NoError(t, sup.Run(ctx))
		assert.Equal(t, 1, httpDoer.count())
		assert.False(t, proc.wasKilled())
	})

	t.Run("SIGTERM during respawn backoff exits cleanly without spawning again", func(t *testing.T) {
		sup, _, pr, _, _ := setupSupervisor(t)
		sigCh := make(chan os.Signal, 1)
		sup.Signals = sigCh
		sup.Clock = &blockingClock{
			onEnterSleep: func() {
				select {
				case sigCh <- unix.SIGTERM:
				default:
				}
			},
		}
		sup.InitialBackoff = 5 * time.Second
		sup.MaxBackoff = 10 * time.Second

		pr.handler = func(_ context.Context, _ ProcessSpec) (RunningProcess, error) {
			p := newFakeProcess(304)
			p.exit(errors.New("crashed"))
			return p, nil
		}

		require.NoError(t, sup.Run(context.Background()))
		assert.Len(t, pr.recorded(), 1)
	})

	t.Run("pre-creates console.log with 0600 _berth:wheel custody and rejects symlink", func(t *testing.T) {
		sup, paths, pr, _, _ := setupSupervisor(t)
		rec := &chownRecorder{}
		sup.Chown = rec.fn()

		pr.handler = func(_ context.Context, _ ProcessSpec) (RunningProcess, error) {
			info, err := os.Lstat(paths.ConsoleLogPath())
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			call, ok := rec.lastFor(paths.ConsoleLogPath())
			require.True(t, ok)
			assert.Equal(t, 499, call.uid)
			assert.Equal(t, 0, call.gid)
			require.NoError(t, os.WriteFile(paths.StopRequestedPath(), []byte("stop"), 0o600))
			p := newFakeProcess(105)
			p.exit(nil)
			return p, nil
		}
		require.NoError(t, sup.Run(context.Background()))

		// Rejects symlink at console.log path.
		require.NoError(t, os.Remove(paths.StopRequestedPath()))
		require.NoError(t, os.Remove(paths.ConsoleLogPath()))
		require.NoError(t, os.Symlink(paths.EFIVarsPath(), paths.ConsoleLogPath()))
		err := sup.Run(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "regular file")
	})

	t.Run("re-checks PFReady before every crash respawn", func(t *testing.T) {
		sup, _, pr, _, _ := setupSupervisor(t)
		var pfCalls atomic.Int32
		sup.PFReady = func(_ context.Context, strict bool) error {
			assert.False(t, strict)
			if pfCalls.Add(1) == 1 {
				return nil
			}
			return errors.New("pf unloaded mid-run")
		}
		pr.handler = func(_ context.Context, _ ProcessSpec) (RunningProcess, error) {
			p := newFakeProcess(210)
			p.exit(errors.New("guest crashed"))
			return p, nil
		}

		err := sup.Run(context.Background())
		require.ErrorIs(t, err, ErrPFNotReady)
		assert.Len(t, pr.recorded(), 1)
		assert.GreaterOrEqual(t, pfCalls.Load(), int32(2))
	})

	t.Run("SIGTERM during waitForPFReady exits cleanly without timing out", func(t *testing.T) {
		sup, _, pr, _, _ := setupSupervisor(t)
		sigCh := make(chan os.Signal, 1)
		sup.Signals = sigCh
		sup.PFReadyTimeout = 60 * time.Second
		sup.PFReadyPollInterval = 5 * time.Second
		sup.PFReady = func(context.Context, bool) error {
			return errors.New("pf still starting")
		}
		sup.Clock = &blockingClock{
			onEnterSleep: func() {
				select {
				case sigCh <- unix.SIGTERM:
				default:
				}
			},
		}

		require.NoError(t, sup.Run(context.Background()))
		assert.Empty(t, pr.recorded())
	})

	t.Run("zero-value defaults and validation errors", func(t *testing.T) {
		sup, _, _, _, _ := setupSupervisor(t)
		zeroSup := &Supervisor{}
		assert.Equal(t, DefaultPFReadyTimeout, zeroSup.pfReadyTimeout())
		assert.Equal(t, defaultPollPeriod, zeroSup.pfPollInterval())
		assert.Equal(t, DefaultShutdownTimeout, zeroSup.shutdownTimeout())
		assert.Equal(t, defaultInitialBackoff, zeroSup.initialBackoff())
		assert.Equal(t, defaultMaxBackoff, zeroSup.maxBackoff())
		assert.Equal(t, defaultHealthyDuration, zeroSup.healthyThreshold())
		assert.IsType(t, RealClock{}, zeroSup.clock())

		sup.Spec = nil
		require.Error(t, sup.Run(context.Background()))

		sup.Spec = testClusterSpec(t)
		sup.ProcessRunner = nil
		require.Error(t, sup.Run(context.Background()))
	})
}
