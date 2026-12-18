package transport

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"berth.io/berth/internal/config"
)

type recordedCmd struct {
	Name  string
	Args  []string
	Env   []string
	Stdin string
}

type fakeRunner struct {
	mu      sync.Mutex
	calls   []recordedCmd
	handler func(ctx context.Context, call recordedCmd) (CmdResult, error)
}

func (f *fakeRunner) Run(ctx context.Context, spec CmdSpec) (CmdResult, error) {
	var stdinStr string
	if spec.Stdin != nil {
		b, err := io.ReadAll(spec.Stdin)
		if err != nil {
			return CmdResult{}, err
		}
		stdinStr = string(b)
	}
	call := recordedCmd{
		Name:  spec.Name,
		Args:  append([]string(nil), spec.Args...),
		Env:   append([]string(nil), spec.Env...),
		Stdin: stdinStr,
	}
	f.mu.Lock()
	f.calls = append(f.calls, call)
	handler := f.handler
	f.mu.Unlock()
	if handler == nil {
		return CmdResult{}, nil
	}
	return handler(ctx, call)
}

func (f *fakeRunner) recorded() []recordedCmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedCmd, len(f.calls))
	copy(out, f.calls)
	return out
}

type fakeProcess struct {
	waitCh     chan error
	mu         sync.Mutex
	signaled   []os.Signal
	killed     bool
	ignoreTerm bool
}

func newFakeProcess() *fakeProcess {
	return &fakeProcess{waitCh: make(chan error, 1)}
}

func (p *fakeProcess) Wait() error {
	return <-p.waitCh
}

func (p *fakeProcess) Signal(sig os.Signal) error {
	p.mu.Lock()
	p.signaled = append(p.signaled, sig)
	ignore := p.ignoreTerm
	p.mu.Unlock()
	if !ignore {
		select {
		case p.waitCh <- nil:
		default:
		}
	}
	return nil
}

func (p *fakeProcess) Kill() error {
	p.mu.Lock()
	p.killed = true
	p.mu.Unlock()
	select {
	case p.waitCh <- errors.New("killed"):
	default:
	}
	return nil
}

type fakeStarter struct {
	startFn func(ctx context.Context, spec CmdSpec) (Process, error)
}

func (s *fakeStarter) Start(ctx context.Context, spec CmdSpec) (Process, error) {
	return s.startFn(ctx, spec)
}

func testWGKey(t *testing.T, seed byte) string {
	t.Helper()
	var key [32]byte
	for i := range key {
		key[i] = seed + byte(i)
	}
	if seed == 0 {
		key[0] = 1
	}
	return base64.StdEncoding.EncodeToString(key[:])
}

func testClusterSpec(t *testing.T) *config.ClusterSpec {
	t.Helper()
	spec := config.DefaultSpec()
	spec.VM.MACAddress = "52:54:00:0a:0b:0c"
	spec.Kubernetes.LocalVolumes = []config.LocalVolumeSpec{
		{Name: "data-store", SizeGiB: 8},
	}
	spec.Network.Peers = []config.PeerSpec{
		{Name: "workstation-a", PublicKey: testWGKey(t, 10), Address: "10.99.0.10/32"},
	}
	spec.ApplyDefaults()
	require.NoError(t, spec.Validate())
	return &spec
}

func isolatedPaths(t *testing.T) Paths {
	t.Helper()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "var", "db", "berth")
	runDir := filepath.Join(dir, "var", "run", "berth-root")
	etcDir := filepath.Join(dir, "etc")
	require.NoError(t, os.MkdirAll(stateDir, 0o750))
	require.NoError(t, os.MkdirAll(runDir, 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(etcDir, "pf.anchors"), 0o750))
	return Paths{
		StateDir:         stateDir,
		RunDir:           runDir,
		ClusterSpec:      filepath.Join(stateDir, "cluster-spec.json"),
		IngressOpen:      filepath.Join(stateDir, "ingress.open"),
		K8sAPICA:         filepath.Join(stateDir, "k8s-api-ca.pem"),
		HostSSHKey:       filepath.Join(stateDir, "berth-op_ed25519"),
		GuestKnownHosts:  filepath.Join(stateDir, "guest_known_hosts"),
		HostWGPrivateKey: filepath.Join(stateDir, "wg-host.key"),
		HostWGPublicKey:  filepath.Join(stateDir, "wg-host.pub"),
		GuestWGPublicKey: filepath.Join(stateDir, "wg-guest.pub"),
		PFConf:           filepath.Join(etcDir, "pf.berth.conf"),
		PFAnchor:         filepath.Join(etcDir, "pf.anchors", "io.berth"),
		DHCPDLeases:      filepath.Join(dir, "var", "db", "dhcpd_leases"),
		WGUtunRaw:        filepath.Join(runDir, "wg.utun.raw"),
		WGUtun:           filepath.Join(runDir, "wg.utun"),
		HostSudoers:      filepath.Join(etcDir, "sudoers.d", "berth-operator"),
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

func writeTestSpecFile(t *testing.T, path string, spec *config.ClusterSpec) {
	t.Helper()
	data, err := spec.MarshalCanonicalJSON()
	require.NoError(t, err)
	require.NoError(t, writeFileAtomic(path, data, 0o600))
}

const (
	samplePFEnabledOut = "Status: Enabled for 0 days 01:02:03\n"
	sampleRootFilter   = `scrub-anchor "com.apple/*" all fragment reassemble
anchor "io.berth" all
anchor "com.apple/*" all
anchor "com.apple.internet-sharing/*" all
`
	sampleRootNAT = `nat-anchor "com.apple/*" all
nat-anchor "com.apple.internet-sharing/*" all
rdr-anchor "io.berth" all
rdr-anchor "com.apple/*" all
rdr-anchor "com.apple.internet-sharing/*" all
`
	sampleBridge100Out = `bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether 12:34:56:78:9a:bc
	inet 192.168.64.1 netmask 0xffffff00 broadcast 192.168.64.255
	status: active
`
	sampleEn0Out = `en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.0.2.50 netmask 0xffffff00 broadcast 192.0.2.255
	status: active
`
	sampleDHCPDLeases = `{
	name=berth
	ip_address=192.168.64.5
	hw_address=1,52:54:0:a:b:c
	identifier=ff,01:02:03:04
	lease=0x6789abcd
}
`
)

func buildWGDump(ifacePub string, peers ...[2]string) string {
	var b strings.Builder
	b.WriteString("(hidden)\t" + ifacePub + "\t51820\toff\n")
	for _, p := range peers {
		b.WriteString(p[0] + "\t(none)\t(none)\t" + p[1] + "\t0\t0\t0\t25\n")
	}
	return b.String()
}
