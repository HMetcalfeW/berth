package vm

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"berth.io/berth/internal/config"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	// Short /tmp root avoids macOS 104-byte sun_path limit in Unix socket tests.
	dir, err := os.MkdirTemp("/tmp", "bvm-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func testHostPaths(t *testing.T) HostPaths {
	t.Helper()
	root := shortTempDir(t)
	return HostPaths{
		StateDir:         filepath.Join(root, "db"),
		RootRunDir:       filepath.Join(root, "run-r"),
		VMRunDir:         filepath.Join(root, "run-v"),
		PhaseADir:        filepath.Join(root, "berth-phase-a"),
		LaunchDaemonsDir: filepath.Join(root, "ld"),
		BerthBinary:      filepath.Join(root, "bin", "berth"),
	}
}

func testClusterSpec(t *testing.T) *config.ClusterSpec {
	t.Helper()
	spec := config.DefaultSpec()
	spec.Kubernetes.LocalVolumes = []config.LocalVolumeSpec{
		{
			Name:         "data",
			SizeGiB:      2,
			MountOptions: []string{"nodev", "nosuid", "noexec"},
			MountPath:    "/var/lib/berth/volumes/data",
		},
	}
	spec.VM.RootDiskGiB = config.MinRootDiskGiB
	require.NoError(t, spec.Validate())
	return &spec
}

func testPhaseAInputs(t *testing.T) PhaseAInputs {
	t.Helper()
	// Split synthetic PEM header markers so static secret scanners do not trip on test fixtures.
	pemBegin := "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
	pemEnd := "-----END " + "OPENSSH PRIVATE KEY-----"
	return PhaseAInputs{
		OperatorSSHPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestOperatorKey berth-op@test",
		GuestSSHHostPrivKey:  pemBegin + "\ntest-key-body\n" + pemEnd + "\n",
		GuestSSHHostPubKey:   "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestGuestHostKey root@berth",
		CompletionNonce:      "0123456789abcdef0123456789abcdef",
	}
}

func testIdentity() HostIdentity {
	return HostIdentity{
		RootUID:    0,
		WheelGID:   0,
		ServiceUID: 499,
		ServiceGID: 499,
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func writeFakeRawImage(t *testing.T, path string) {
	t.Helper()
	buf := make([]byte, 1024)
	buf[510] = 0x55
	buf[511] = 0xaa
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, buf, 0o600))
}

func writeFakeQCOW2Image(t *testing.T, path string) {
	t.Helper()
	buf := append([]byte{'Q', 'F', 'I', 0xfb}, make([]byte, 512)...)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, buf, 0o600))
}

func writeFakeBinary(t *testing.T, path string, body []byte) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, body, 0o600))
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

type tarMember struct {
	name     string
	typeflag byte
	body     []byte
	linkname string
}

func writeTestTarGz(t *testing.T, path string, members []tarMember) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, m := range members {
		tf := m.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		var hdr *tar.Header
		if tf == tar.TypeXGlobalHeader {
			hdr = &tar.Header{
				Typeflag:   tar.TypeXGlobalHeader,
				PAXRecords: map[string]string{"comment": "berth-pax-global"},
			}
		} else {
			hdr = &tar.Header{
				Name:     m.name,
				Mode:     0o644,
				Size:     int64(len(m.body)),
				Typeflag: tf,
				Linkname: m.linkname,
			}
			if tf == tar.TypeDir {
				hdr.Mode = 0o755
				hdr.Size = 0
			}
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if tf == tar.TypeReg && len(m.body) > 0 {
			_, err := tw.Write(m.body)
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	require.NoError(t, WriteFileAtomic(path, buf.Bytes(), 0o600))
	digest, err := FileSHA256(path)
	require.NoError(t, err)
	return digest
}

type fakeExitError struct {
	code int
	msg  string
}

func (e fakeExitError) Error() string { return e.msg }
func (e fakeExitError) ExitCode() int { return e.code }

type chownCall struct {
	path string
	uid  int
	gid  int
}

type chownRecorder struct {
	mu    sync.Mutex
	calls []chownCall
	errOn map[string]error
}

func (r *chownRecorder) fn() ChownFunc {
	return func(path string, uid, gid int) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.calls = append(r.calls, chownCall{path: path, uid: uid, gid: gid})
		if err, ok := r.errOn[path]; ok {
			return err
		}
		if err, ok := r.errOn["*"]; ok {
			return err
		}
		return nil
	}
}

func (r *chownRecorder) lastFor(path string) (chownCall, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.calls) - 1; i >= 0; i-- {
		if r.calls[i].path == path {
			return r.calls[i], true
		}
	}
	return chownCall{}, false
}

type cmdCall struct {
	name string
	args []string
}

type fakeCmdRunner struct {
	mu      sync.Mutex
	calls   []cmdCall
	handler func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (r *fakeCmdRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	copied := append([]string(nil), args...)
	r.calls = append(r.calls, cmdCall{name: name, args: copied})
	handler := r.handler
	r.mu.Unlock()
	if handler != nil {
		return handler(ctx, name, args...)
	}
	return nil, nil
}

func (r *fakeCmdRunner) recorded() []cmdCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]cmdCall, len(r.calls))
	copy(out, r.calls)
	return out
}

type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	sleeps  []time.Duration
	onSleep func(d time.Duration)
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.sleeps = append(c.sleeps, d)
	cb := c.onSleep
	c.mu.Unlock()
	if cb != nil {
		cb(d)
	}
	return ctx.Err()
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type blockingClock struct {
	onEnterSleep func()
}

func (b *blockingClock) Now() time.Time {
	return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
}

func (b *blockingClock) Sleep(ctx context.Context, _ time.Duration) error {
	if b.onEnterSleep != nil {
		b.onEnterSleep()
	}
	<-ctx.Done()
	return ctx.Err()
}

type fakeProcess struct {
	pid       int
	waitCh    chan error
	mu        sync.Mutex
	signals   []os.Signal
	killed    bool
	onSignal  func(sig os.Signal)
	onKill    func()
	closeOnce sync.Once
}

func newFakeProcess(pid int) *fakeProcess {
	return &fakeProcess{
		pid:    pid,
		waitCh: make(chan error, 1),
	}
}

func (p *fakeProcess) PID() int { return p.pid }

func (p *fakeProcess) Wait() error { return <-p.waitCh }

func (p *fakeProcess) exit(err error) {
	p.closeOnce.Do(func() {
		p.waitCh <- err
	})
}

func (p *fakeProcess) Signal(sig os.Signal) error {
	p.mu.Lock()
	p.signals = append(p.signals, sig)
	cb := p.onSignal
	p.mu.Unlock()
	if cb != nil {
		cb(sig)
	}
	return nil
}

func (p *fakeProcess) Kill() error {
	p.mu.Lock()
	p.killed = true
	cb := p.onKill
	p.mu.Unlock()
	if cb != nil {
		cb()
	}
	return nil
}

func (p *fakeProcess) wasKilled() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.killed
}

func (p *fakeProcess) receivedSignals() []os.Signal {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]os.Signal(nil), p.signals...)
}

type fakeProcessRunner struct {
	mu      sync.Mutex
	specs   []ProcessSpec
	handler func(ctx context.Context, spec ProcessSpec) (RunningProcess, error)
}

func (r *fakeProcessRunner) Start(ctx context.Context, spec ProcessSpec) (RunningProcess, error) {
	r.mu.Lock()
	r.specs = append(r.specs, spec)
	handler := r.handler
	r.mu.Unlock()
	if handler != nil {
		return handler(ctx, spec)
	}
	return nil, errors.New("unexpected process start")
}

func (r *fakeProcessRunner) recorded() []ProcessSpec {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]ProcessSpec(nil), r.specs...)
}

type fakeHTTPDoer struct {
	mu      sync.Mutex
	reqs    []*http.Request
	bodies  []string
	handler func(req *http.Request, body string) (*http.Response, error)
}

func (f *fakeHTTPDoer) Do(req *http.Request) (*http.Response, error) {
	var bodyStr string
	if req.Body != nil {
		raw, _ := io.ReadAll(req.Body)
		bodyStr = string(raw)
	}
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	f.bodies = append(f.bodies, bodyStr)
	h := f.handler
	f.mu.Unlock()
	if h != nil {
		return h(req, bodyStr)
	}
	return &http.Response{
		StatusCode: http.StatusAccepted,
		Body:       io.NopCloser(strings.NewReader("")),
	}, nil
}

func (f *fakeHTTPDoer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}
