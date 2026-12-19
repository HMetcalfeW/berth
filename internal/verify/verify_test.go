package verify_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/distro"
	"berth.io/berth/internal/transport"
	"berth.io/berth/internal/verify"
	"berth.io/berth/internal/vm"
)

func testWGKey(t *testing.T, seed byte) string {
	t.Helper()
	var raw [32]byte
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(raw[:])
}

type fakeCmdRunner struct {
	handler func(spec transport.CmdSpec) (transport.CmdResult, error)
}

func (f *fakeCmdRunner) Run(_ context.Context, spec transport.CmdSpec) (transport.CmdResult, error) {
	return f.handler(spec)
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

type fakeFileInfo struct {
	name string
	mode fs.FileMode
	sys  any
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return f.sys }

func ownershipStatWrapper(base verify.FileStatter, overrides map[string]*syscall.Stat_t) verify.FileStatter {
	return func(path string) (os.FileInfo, error) {
		info, err := base(path)
		if err != nil {
			return nil, err
		}
		if st, ok := overrides[path]; ok {
			return fakeFileInfo{name: info.Name(), mode: info.Mode(), sys: st}, nil
		}
		return info, nil
	}
}

type verifyFixture struct {
	vmPaths        vm.HostPaths
	transportPaths transport.Paths
	spec           *config.ClusterSpec
	hostPub        string
	hostPriv       string
	guestPub       string
	peerPub        string

	psOut             string
	psErr             error
	launchctlOut      map[string]string
	launchctlErr      map[string]error
	wgShowHostOut     string
	wgShowHostErr     error
	wgPubkeyOut       string
	pfInfoOut         string
	pfRootFilterOut   string
	pfRootNatOut      string
	pfAnchorSrOut     string
	pfAnchorSnOut     string
	pfAnchorSnErr     error
	sysctlForwardOut  string
	sysctlForwardErr  error
	guestNFTOut       string
	guestNFTErr       error
	guestSSOut        string
	guestSSErr        error
	guestWGDumpOut    string
	guestWGDumpErr    error
	guestUnitsOut     string
	guestUnitsErr     error
	guestMaintOut     string
	guestMaintErr     error
	guestSysctlOut    string
	guestSysctlErr    error
	guestEth0MACOut   string
	guestEth0MACErr   error
	guestDiagOut      string
	guestDiagErr      error
	guestKubeconfOut  string
	guestKubeconfErr  error
	guestAuditDirOut  string
	guestAuditLogOut  string
	guestK3sCfgOut    string
	guestAuditPolOut  string
	guestPSACfgOut    string
	guestSecretboxOut string
	guestK3sCheckErr  error
	guestDNSProbeErr  error

	k8s *fakeK8sApplier
}

func newPassingFixture(t *testing.T) *verifyFixture {
	t.Helper()
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	vmDir := filepath.Join(stateDir, "vm")
	rootRunDir := filepath.Join(root, "run-root")
	launchDir := filepath.Join(root, "LaunchDaemons")

	sockDir, err := os.MkdirTemp("/tmp", "berth-verify-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	require.NoError(t, os.MkdirAll(vmDir, 0o750))
	chmodForTest(t, stateDir, 0o710)
	chmodForTest(t, vmDir, 0o750)
	require.NoError(t, os.MkdirAll(rootRunDir, 0o700))
	require.NoError(t, os.MkdirAll(launchDir, 0o750))

	vmPaths := vm.HostPaths{
		StateDir:         stateDir,
		RootRunDir:       rootRunDir,
		VMRunDir:         sockDir,
		PhaseADir:        filepath.Join(root, "phase-a"),
		LaunchDaemonsDir: launchDir,
		BerthBinary:      "/usr/local/bin/berth",
	}

	tPaths := transport.DefaultPaths()
	tPaths.StateDir = stateDir
	tPaths.RunDir = rootRunDir
	tPaths.ClusterSpec = vmPaths.ClusterSpecPath()
	tPaths.IngressOpen = vmPaths.IngressOpenPath()
	tPaths.K8sAPICA = vmPaths.K8sAPICAPath()
	tPaths.HostSSHKey = vmPaths.OperatorSSHKeyPath()
	tPaths.GuestKnownHosts = vmPaths.GuestKnownHostsPath()
	tPaths.HostWGPrivateKey = filepath.Join(stateDir, "wg-host.key")
	tPaths.HostWGPublicKey = filepath.Join(stateDir, "wg-host.pub")
	tPaths.GuestWGPublicKey = filepath.Join(stateDir, "wg-guest.pub")
	tPaths.WGUtunRaw = filepath.Join(rootRunDir, "wg.utun.raw")
	tPaths.WGUtun = filepath.Join(rootRunDir, "wg.utun")
	tPaths.HostSudoers = filepath.Join(root, "berth-operator")
	tPaths.HostBerthBin = filepath.Join(root, "berth")

	hostPriv := testWGKey(t, 1)
	hostPub := testWGKey(t, 2)
	guestPub := testWGKey(t, 4)
	peerPub := testWGKey(t, 5)

	spec := config.DefaultSpec()
	spec.Network.Peers = []config.PeerSpec{{
		Name:      "workstation",
		PublicKey: peerPub,
		Address:   "10.99.0.10/32",
	}}
	specBytes, err := spec.MarshalCanonicalJSON()
	require.NoError(t, err)
	writeFileWithMode(t, vmPaths.ClusterSpecPath(), specBytes, 0o600)
	writeFileWithMode(t, vmPaths.OperatorSSHKeyPath(), []byte("dummy-ed25519-key\n"), 0o400)
	writeFileWithMode(t, vmPaths.GuestKnownHostsPath(), []byte("10.99.0.1 ssh-ed25519 AAAAtest\n"), 0o600)
	writeFileWithMode(t, tPaths.HostWGPrivateKey, []byte(hostPriv+"\n"), 0o600)
	writeFileWithMode(t, tPaths.HostWGPublicKey, []byte(hostPub+"\n"), 0o644)
	writeFileWithMode(t, tPaths.GuestWGPublicKey, []byte(guestPub+"\n"), 0o644)
	writeFileWithMode(t, tPaths.WGUtun, []byte("utun7\n"), 0o644)
	writeFileWithMode(t, tPaths.HostSudoers, []byte("%admin ALL=(root) NOPASSWD: /usr/local/bin/berth ingress close\n"), 0o440)
	writeFileWithMode(t, tPaths.HostBerthBin, []byte("bin"), 0o755)

	require.NoError(t, vm.InstallLaunchDaemons(vmPaths, vm.HostIdentity{}, nil))

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", vmPaths.VFKitSocketPath())
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	anchorClosed, err := transport.RenderPFAnchor(&spec, transport.PFAnchorState{
		BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
		VMNetGateway: netip.MustParseAddr("192.168.64.1"),
		VMIP:         netip.MustParseAddr("192.168.64.2"),
		OperatorUtun: "utun7",
		IngressOpen:  false,
		IPForwarding: true,
	})
	require.NoError(t, err)

	nftOut := realisticGuestNFTList()
	fx := &verifyFixture{
		vmPaths:        vmPaths,
		transportPaths: tPaths,
		spec:           &spec,
		hostPub:        hostPub,
		hostPriv:       hostPriv,
		guestPub:       guestPub,
		peerPub:        peerPub,
		psOut: strings.Join([]string{
			"root 1 /sbin/launchd",
			"_berth 4242 /usr/local/bin/vfkit --cpus 6 --memory 10240 --bootloader efi,variable-store=/var/db/berth/vm/efi-vars.bin --device virtio-blk,path=/var/db/berth/vm/root.img --device virtio-net,nat,mac=52:54:00:0a:0b:0c --device virtio-serial,logFilePath=/var/db/berth/vm/console.log --device virtio-rng --restful-uri unix:///var/run/berth-vm/vfkit.sock",
		}, "\n") + "\n",
		launchctlOut: map[string]string{
			"system/io.berth.vm": "system/io.berth.vm = {\n\tstate = running\n}\n",
			"system/io.berth.pf": "system/io.berth.pf = {\n\tstate = running\n}\n",
			"system/io.berth.wg": "system/io.berth.wg = {\n\tstate = running\n}\n",
		},
		launchctlErr: map[string]error{},
		wgShowHostOut: fmt.Sprintf("(hidden)\t%s\t0\toff\n%s\t(none)\t192.168.64.2:51820\t10.99.0.1/32,10.99.1.0/24\t1700000100\t1024\t2048\t25\n",
			hostPub, guestPub),
		wgPubkeyOut:      hostPub + "\n",
		pfInfoOut:        "Status: Enabled for 0 days 01:00:00\n",
		pfRootFilterOut:  "anchor \"io.berth\" all\nanchor \"com.apple/*\" all\nanchor \"com.apple.internet-sharing/*\" all\n",
		pfRootNatOut:     "nat-anchor \"com.apple/*\" all\nnat-anchor \"com.apple.internet-sharing/*\" all\nrdr-anchor \"io.berth\" all\nrdr-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple.internet-sharing/*\" all\n",
		pfAnchorSrOut:    anchorClosed,
		pfAnchorSnOut:    "",
		sysctlForwardOut: "1\n",
		guestNFTOut:      nftOut,
		guestSSOut: strings.Join([]string{
			"State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process",
			`LISTEN 0      128    10.99.0.1:22       0.0.0.0:*         users:(("sshd",pid=912,fd=3))`,
			`LISTEN 0      4096   10.99.0.1:6443     0.0.0.0:*         users:(("k3s-server",pid=1100,fd=12))`,
		}, "\n") + "\n",
		guestWGDumpOut: fmt.Sprintf("(hidden)\t%s\t51820\toff\n%s\t(none)\t192.168.64.1:54321\t10.99.0.254/32\t1700000100\t512\t512\toff\n",
			guestPub, hostPub),
		guestUnitsOut: strings.Join([]string{
			"Id=berth-net-sync-boot.service",
			"LoadState=loaded",
			"ActiveState=active",
			"UnitFileState=enabled",
			"",
			"Id=berth-net-sync.path",
			"LoadState=loaded",
			"ActiveState=active",
			"UnitFileState=enabled",
			"",
			"Id=berth-maint-close.timer",
			"LoadState=loaded",
			"ActiveState=inactive",
			"UnitFileState=static",
		}, "\n") + "\n",
		guestMaintOut: "",
		guestSysctlOut: strings.Join([]string{
			"net.ipv6.conf.all.disable_ipv6 = 1",
			"net.ipv6.conf.default.disable_ipv6 = 1",
			"net.ipv6.conf.eth0.disable_ipv6 = 1",
			"net.ipv6.conf.all.accept_ra = 0",
			"net.ipv6.conf.default.accept_ra = 0",
			"vm.panic_on_oom = 0",
			"vm.overcommit_memory = 1",
			"kernel.panic = 10",
			"kernel.panic_on_oops = 1",
			"kernel.keys.root_maxkeys = 1000000",
			"kernel.keys.root_maxbytes = 25000000",
			"kernel.apparmor_restrict_unprivileged_userns = 1",
			"net.ipv4.ip_forward = 1",
			"net.ipv4.conf.all.rp_filter = 0",
			"net.ipv4.conf.default.rp_filter = 0",
			"net.ipv4.conf.wg0.rp_filter = 1",
			"net.ipv4.conf.eth0.rp_filter = 1",
		}, "\n") + "\n",
		guestEth0MACOut: "52:54:00:0a:0b:0c\n",
	}
	populateClusterFixture(t, fx)
	return fx
}

// realisticGuestNFTList mirrors actual Linux `nft -u list table inet berth` output,
// including resolved user names (`meta skuid "_chrony"`), packet/byte counters,
// and kernel-canonicalized chain headers.
func realisticGuestNFTList() string {
	return `table inet berth {
	set vmnet_gw {
		type ipv4_addr
		elements = { 192.168.64.1 }
	}

	set bridge100_cidr {
		type ipv4_addr
		flags interval
		elements = { 192.168.64.0/24 }
	}

	set maint_dns_uids {
		typeof meta skuid
		flags timeout
	}

	set maint_root_tcp {
		type inet_service
		flags timeout
	}

	set maint_apt_tcp {
		type inet_service
		flags timeout
	}

	chain prerouting {
		type filter hook prerouting priority raw; policy accept;
		iifname "eth0" ip saddr 10.99.0.0/24 counter packets 0 bytes 0 drop
		iifname "eth0" ip daddr { 10.42.0.0/16, 10.43.0.0/16, 10.99.1.0/24 } counter packets 0 bytes 0 drop
	}

	chain input {
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		ct state established,related accept
		iifname "eth0" udp sport 67 udp dport 68 accept
		iifname "wg0" ip saddr 10.99.0.254 tcp dport { 22, 6443 } accept
		iifname "eth0" udp dport 51820 accept
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		iifname "wg0" oifname { "eth0", "wg0" } drop
	}

	chain output {
		type filter hook output priority filter; policy drop;
		oifname { "lo", "wg0" } accept
		meta skuid "_chrony" oifname "eth0" ip daddr @vmnet_gw meta l4proto { tcp, udp } th dport 53 accept
		meta skuid @maint_dns_uids oifname "eth0" ip daddr @vmnet_gw meta l4proto { tcp, udp } th dport 53 accept
		meta skuid "root" oifname "eth0" tcp dport @maint_root_tcp accept
		meta skuid "_apt" oifname "eth0" tcp dport @maint_apt_tcp accept
		oifname "eth0" meta l4proto { tcp, udp } th dport 53 counter packets 0 bytes 0 drop
		oifname "eth0" tcp dport { 80, 443 } counter packets 0 bytes 0 drop
		ct state established,related accept
		oifname "eth0" udp sport 68 udp dport 67 accept
		meta skuid "_chrony" oifname "eth0" udp dport 123 accept
		oifname "eth0" udp dport 123 counter packets 0 bytes 0 drop
		oifname "eth0" ip daddr @bridge100_cidr udp sport 51820 accept
		oifname "eth0" ip daddr 192.0.2.0/24 udp sport 51820 accept
	}
}
`
}

func chmodForTest(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	require.NoError(t, os.Chmod(path, mode))
}

func writeFileWithMode(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, data, 0o600))
	chmodForTest(t, path, mode)
}

func (f *verifyFixture) verifier() *verify.Verifier {
	runner := &fakeCmdRunner{handler: f.handleCmd}
	v := verify.NewVerifier(f.vmPaths, f.transportPaths, runner, nil)
	v.K8sClient = f.k8s
	return v
}

func (f *verifyFixture) handleCmd(spec transport.CmdSpec) (transport.CmdResult, error) {
	switch spec.Name {
	case "/bin/ps":
		return transport.CmdResult{Stdout: []byte(f.psOut)}, f.psErr
	case "/bin/launchctl":
		if len(spec.Args) == 2 && spec.Args[0] == "print" {
			target := spec.Args[1]
			return transport.CmdResult{Stdout: []byte(f.launchctlOut[target])}, f.launchctlErr[target]
		}
	case f.transportPaths.WGBin:
		if len(spec.Args) == 3 && spec.Args[0] == "show" && spec.Args[2] == "dump" {
			return transport.CmdResult{Stdout: []byte(f.wgShowHostOut)}, f.wgShowHostErr
		}
		if len(spec.Args) == 1 && spec.Args[0] == "pubkey" {
			return transport.CmdResult{Stdout: []byte(f.wgPubkeyOut)}, nil
		}
	case f.transportPaths.PFctlBin:
		return f.handlePFctl(spec.Args)
	case f.transportPaths.SysctlBin:
		return transport.CmdResult{Stdout: []byte(f.sysctlForwardOut)}, f.sysctlForwardErr
	case f.transportPaths.SSHBin:
		return f.handleSSH(spec.Args)
	}
	return transport.CmdResult{}, fmt.Errorf("unexpected command %s %v", spec.Name, spec.Args)
}

func (f *verifyFixture) handlePFctl(args []string) (transport.CmdResult, error) {
	joined := strings.Join(args, " ")
	switch joined {
	case "-si":
		return transport.CmdResult{Stdout: []byte(f.pfInfoOut)}, nil
	case "-sr":
		return transport.CmdResult{Stdout: []byte(f.pfRootFilterOut)}, nil
	case "-sn":
		return transport.CmdResult{Stdout: []byte(f.pfRootNatOut)}, nil
	case "-a io.berth -sr":
		return transport.CmdResult{Stdout: []byte(f.pfAnchorSrOut)}, nil
	case "-a io.berth -sn":
		return transport.CmdResult{Stdout: []byte(f.pfAnchorSnOut)}, f.pfAnchorSnErr
	default:
		return transport.CmdResult{}, fmt.Errorf("unexpected pfctl args %q", joined)
	}
}

func (f *verifyFixture) handleSSH(args []string) (transport.CmdResult, error) {
	sep := -1
	for i, arg := range args {
		if arg == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(args) {
		return transport.CmdResult{}, fmt.Errorf("missing remote args in ssh %v", args)
	}
	remote := strings.Join(args[sep+1:], " ")
	switch {
	case remote == "sudo -n /usr/local/libexec/berth-maint nft-list":
		return transport.CmdResult{Stdout: []byte(f.guestNFTOut)}, f.guestNFTErr
	case remote == "sudo -n /usr/local/libexec/berth-maint ss-tlnp":
		return transport.CmdResult{Stdout: []byte(f.guestSSOut)}, f.guestSSErr
	case remote == "sudo -n /usr/local/libexec/berth-maint wg-dump":
		return transport.CmdResult{Stdout: []byte(f.guestWGDumpOut)}, f.guestWGDumpErr
	case strings.HasPrefix(remote, "systemctl show -p"):
		return transport.CmdResult{Stdout: []byte(f.guestUnitsOut)}, f.guestUnitsErr
	case remote == "cat /run/berth/maint-sets.nft":
		return transport.CmdResult{Stdout: []byte(f.guestMaintOut)}, f.guestMaintErr
	case strings.HasPrefix(remote, "/usr/sbin/sysctl "):
		return transport.CmdResult{Stdout: []byte(f.guestSysctlOut)}, f.guestSysctlErr
	case remote == "cat /sys/class/net/eth0/address":
		return transport.CmdResult{Stdout: []byte(f.guestEth0MACOut)}, f.guestEth0MACErr
	case remote == "sudo -n /usr/local/libexec/berth-maint diag":
		return transport.CmdResult{Stdout: []byte(f.guestDiagOut)}, f.guestDiagErr
	case remote == "sudo -n /usr/local/libexec/berth-maint k3s-config-check":
		if f.guestK3sCheckErr != nil {
			return transport.CmdResult{}, f.guestK3sCheckErr
		}
		return transport.CmdResult{Stdout: []byte(f.renderK3sConfigCheck())}, nil
	case remote == "sudo -n "+distro.KubeconfigScriptPath:
		return transport.CmdResult{Stdout: []byte(f.guestKubeconfOut)}, f.guestKubeconfErr
	case remote == "sudo -n /usr/local/libexec/berth-maint dns-probe":
		return transport.CmdResult{}, f.guestDNSProbeErr
	default:
		return transport.CmdResult{}, fmt.Errorf("unexpected ssh remote command %q", remote)
	}
}

func (f *verifyFixture) renderK3sConfigCheck() string {
	var b strings.Builder
	writeSection := func(name, content string) {
		b.WriteString("=== ")
		b.WriteString(name)
		b.WriteString(" ===\n")
		b.WriteString(content)
		if content != "" && !strings.HasSuffix(content, "\n") {
			b.WriteByte('\n')
		}
	}
	writeSection("k3s-config", f.guestK3sCfgOut)
	writeSection("audit-policy", f.guestAuditPolOut)
	writeSection("psa-config", f.guestPSACfgOut)
	writeSection("audit-dir-stat", f.guestAuditDirOut)
	writeSection("audit-log-stat", f.guestAuditLogOut)
	writeSection("state-db-secretbox", f.guestSecretboxOut)
	return b.String()
}

func TestResolveSuite(t *testing.T) {
	allWant := []string{
		"V-H0", "V-H1", "V-H2",
		"V-N1", "V-N1c", "V-N1d", "V-N5",
		"V-B-K8S", "V-N3", "V-B-PERIM", "V-S10",
		"V-B-FQDN", "V-B-ATREST", "V-B-ADM", "V-B-PKI",
	}
	clusterWant := []string{
		"V-B-K8S", "V-N3", "V-B-PERIM", "V-S10",
		"V-B-FQDN", "V-B-ATREST", "V-B-ADM", "V-B-PKI",
	}
	tests := []struct {
		name      string
		suite     string
		wantGates []string
		wantErr   bool
	}{
		{name: "default empty", suite: "", wantGates: allWant},
		{name: "all", suite: "all", wantGates: allWant},
		{name: "host", suite: "host", wantGates: []string{"V-H0", "V-H1", "V-H2"}},
		{name: "transport", suite: "transport", wantGates: []string{"V-N1", "V-N1c", "V-N1d", "V-N5"}},
		{name: "cluster", suite: "cluster", wantGates: clusterWant},
		{name: "single gate V-H0", suite: "V-H0", wantGates: []string{"V-H0"}},
		{name: "single gate V-N1d", suite: "V-N1d", wantGates: []string{"V-N1d"}},
		{name: "single gate V-B-K8S", suite: "V-B-K8S", wantGates: []string{"V-B-K8S"}},
		{name: "single gate V-B-PKI", suite: "V-B-PKI", wantGates: []string{"V-B-PKI"}},
		{name: "unknown suite rejected", suite: "bogus", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := verify.ResolveSuite(tc.suite)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantGates, got)
		})
	}
}

func TestVerifierRunAllAndSubsets(t *testing.T) {
	fx := newPassingFixture(t)
	v := fx.verifier()

	allRep, err := v.Run(context.Background(), verify.SuiteAll)
	require.NoError(t, err)
	assert.True(t, allRep.AllPassed())
	assert.Equal(t, 15, allRep.Passed)
	assert.Equal(t, 0, allRep.Failed)
	assert.Equal(t, 0, allRep.Skipped)
	assert.Len(t, allRep.Results, 15)

	hostRep, err := v.Run(context.Background(), verify.SuiteHost)
	require.NoError(t, err)
	assert.True(t, hostRep.AllPassed())
	assert.Equal(t, 3, hostRep.Passed)

	trRep, err := v.Run(context.Background(), verify.SuiteTransport)
	require.NoError(t, err)
	assert.True(t, trRep.AllPassed())
	assert.Equal(t, 4, trRep.Passed)

	clusterRep, err := v.Run(context.Background(), verify.SuiteCluster)
	require.NoError(t, err)
	assert.True(t, clusterRep.AllPassed())
	assert.Equal(t, 8, clusterRep.Passed)

	emptyRep, err := v.Run(context.Background(), "")
	require.NoError(t, err)
	assert.Equal(t, verify.SuiteAll, emptyRep.Suite)
	assert.True(t, emptyRep.AllPassed())

	_, err = v.Run(context.Background(), "nonexistent")
	require.Error(t, err)
}

func TestNewVerifierAndZeroDefaults(t *testing.T) {
	vNilRunner := verify.NewVerifier(vm.HostPaths{}, transport.Paths{}, nil, nil)
	require.NotNil(t, vNilRunner)
	assert.NotNil(t, vNilRunner.Runner)
	assert.NotNil(t, vNilRunner.ReadFile)
	assert.NotNil(t, vNilRunner.Stat)

	// Zero-value Verifier resolves default paths/stat/readFile without panicking.
	zero := &verify.Verifier{
		Stat: func(string) (os.FileInfo, error) {
			return nil, os.ErrNotExist
		},
	}
	rep, err := zero.Run(context.Background(), verify.GateVH0)
	require.NoError(t, err)
	require.Len(t, rep.Results, 1)
	assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
}

func TestReportFormattingAndAllPassed(t *testing.T) {
	var nilReport *verify.Report
	assert.False(t, nilReport.AllPassed())
	require.Error(t, nilReport.FormatText(&bytes.Buffer{}))
	require.Error(t, nilReport.FormatJSON(&bytes.Buffer{}))

	empty := &verify.Report{Suite: "all"}
	assert.False(t, empty.AllPassed())

	rep := &verify.Report{
		Suite:   "host",
		Passed:  1,
		Failed:  1,
		Skipped: 1,
		Results: []verify.CheckResult{
			{ID: "V-H0", Name: "Custody", Status: verify.StatusPass, Details: "ok"},
			{ID: "V-H1", Name: "Confinement", Status: verify.StatusFail, Error: "bad mode"},
			{ID: "V-H2", Name: "Daemons", Status: verify.StatusSkip},
		},
	}
	assert.False(t, rep.AllPassed())
	require.Error(t, rep.FormatText(nil))
	require.Error(t, rep.FormatJSON(nil))
	require.Error(t, rep.FormatText(failingWriter{}))

	var textBuf bytes.Buffer
	require.NoError(t, rep.FormatText(&textBuf))
	out := textBuf.String()
	assert.Contains(t, out, "Suite: host")
	assert.Contains(t, out, "[PASS] V-H0")
	assert.Contains(t, out, "[FAIL] V-H1")
	assert.Contains(t, out, "bad mode")
	assert.Contains(t, out, "[SKIP] V-H2")
	assert.Contains(t, out, "Summary: 1 passed, 1 failed, 1 skipped")

	var jsonBuf bytes.Buffer
	require.NoError(t, rep.FormatJSON(&jsonBuf))
	var decoded verify.Report
	require.NoError(t, json.Unmarshal(jsonBuf.Bytes(), &decoded))
	assert.Equal(t, rep.Suite, decoded.Suite)
	assert.Equal(t, rep.Passed, decoded.Passed)
	assert.Equal(t, rep.Failed, decoded.Failed)
	assert.Equal(t, rep.Skipped, decoded.Skipped)
	assert.Len(t, decoded.Results, 3)
}

func TestGateVH0(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture, v *verify.Verifier)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "valid host custody passes",
			wantPass: true,
		},
		{
			name: "wrong state dir mode fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				chmodForTest(t, fx.vmPaths.StateDir, 0o755)
			},
			wantErrSub: "0710",
		},
		{
			name: "wrong vm dir mode fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				chmodForTest(t, fx.vmPaths.VMDir(), 0o700)
			},
			wantErrSub: "0750",
		},
		{
			name: "wrong cluster-spec mode fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				chmodForTest(t, fx.vmPaths.ClusterSpecPath(), 0o644)
			},
			wantErrSub: "0600",
		},
		{
			name: "invalid cluster-spec JSON fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				writeFileWithMode(t, fx.vmPaths.ClusterSpecPath(), []byte(`{"unknownField": true}`), 0o600)
			},
			wantErrSub: "validate cluster spec",
		},
		{
			name: "wrong ssh key mode fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				require.NoError(t, os.Chmod(fx.vmPaths.OperatorSSHKeyPath(), 0o600))
			},
			wantErrSub: "0400",
		},
		{
			name: "malformed plist XML fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				writeFileWithMode(t, fx.vmPaths.PlistPath(vm.ServiceLabelPF), []byte("<plist><unclosed>"), 0o644)
			},
			wantErrSub: "invalid XML",
		},
		{
			name: "plist missing expected label fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				writeFileWithMode(t, fx.vmPaths.PlistPath(vm.ServiceLabelWG), []byte("<plist><dict><string>wrong</string></dict></plist>"), 0o644)
			},
			wantErrSub: "missing expected label",
		},
		{
			name: "vm plist missing ExitTimeOut fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				writeFileWithMode(t, fx.vmPaths.PlistPath(vm.ServiceLabelVM), []byte("<plist><dict><string>io.berth.vm</string></dict></plist>"), 0o644)
			},
			wantErrSub: "ExitTimeOut",
		},
		{
			name: "lingering phase-a dir fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				require.NoError(t, os.MkdirAll(fx.vmPaths.PhaseADir, 0o700))
			},
			wantErrSub: "Phase A",
		},
		{
			name: "present vm-inhibit fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				writeFileWithMode(t, fx.vmPaths.VMInhibitPath(), []byte("destroy\n"), 0o600)
			},
			wantErrSub: "vm-inhibit",
		},
		{
			name: "symlink state dir rejected",
			mutate: func(_ *testing.T, fx *verifyFixture, v *verify.Verifier) {
				orig := v.Stat
				v.Stat = func(path string) (os.FileInfo, error) {
					if path == fx.vmPaths.StateDir {
						return fakeFileInfo{name: "state", mode: os.ModeSymlink | 0o710}, nil
					}
					return orig(path)
				}
			},
			wantErrSub: "real directory",
		},
		{
			name: "valid ownership custody with CheckOwnership enabled passes",
			mutate: func(_ *testing.T, fx *verifyFixture, v *verify.Verifier) {
				v.CheckOwnership = true
				v.ExpectedIdentity = vm.HostIdentity{RootUID: 0, WheelGID: 0, ServiceUID: 300, ServiceGID: 300}
				v.Stat = ownershipStatWrapper(v.Stat, map[string]*syscall.Stat_t{
					fx.vmPaths.StateDir:                     {Uid: 0, Gid: 300},
					fx.vmPaths.VMDir():                      {Uid: 0, Gid: 300},
					fx.vmPaths.ClusterSpecPath():            {Uid: 0, Gid: 0},
					fx.vmPaths.OperatorSSHKeyPath():         {Uid: 0, Gid: 0},
					fx.vmPaths.PlistPath(vm.ServiceLabelVM): {Uid: 0, Gid: 0},
					fx.vmPaths.PlistPath(vm.ServiceLabelPF): {Uid: 0, Gid: 0},
					fx.vmPaths.PlistPath(vm.ServiceLabelWG): {Uid: 0, Gid: 0},
					fx.transportPaths.HostSudoers:           {Uid: 0, Gid: 0},
					fx.transportPaths.HostBerthBin:          {Uid: 0, Gid: 80},
				})
			},
			wantPass: true,
		},
		{
			name: "absent optional sudoers and berth binary still passes",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				require.NoError(t, os.Remove(fx.transportPaths.HostSudoers))
				require.NoError(t, os.Remove(fx.transportPaths.HostBerthBin))
			},
			wantPass: true,
		},
		{
			name: "permissive host sudoers mode fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				chmodForTest(t, fx.transportPaths.HostSudoers, 0o644)
			},
			wantErrSub: "0440",
		},
		{
			name: "group-writable berth binary fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				chmodForTest(t, fx.transportPaths.HostBerthBin, 0o775)
			},
			wantErrSub: "group/world-writable",
		},
		{
			name: "non-root berth binary UID fails CheckOwnership",
			mutate: func(_ *testing.T, fx *verifyFixture, v *verify.Verifier) {
				v.CheckOwnership = true
				v.ExpectedIdentity = vm.HostIdentity{RootUID: 0, WheelGID: 0, ServiceUID: 300, ServiceGID: 300}
				v.Stat = ownershipStatWrapper(v.Stat, map[string]*syscall.Stat_t{
					fx.vmPaths.StateDir:                     {Uid: 0, Gid: 300},
					fx.vmPaths.VMDir():                      {Uid: 0, Gid: 300},
					fx.vmPaths.ClusterSpecPath():            {Uid: 0, Gid: 0},
					fx.vmPaths.OperatorSSHKeyPath():         {Uid: 0, Gid: 0},
					fx.vmPaths.PlistPath(vm.ServiceLabelVM): {Uid: 0, Gid: 0},
					fx.vmPaths.PlistPath(vm.ServiceLabelPF): {Uid: 0, Gid: 0},
					fx.vmPaths.PlistPath(vm.ServiceLabelWG): {Uid: 0, Gid: 0},
					fx.transportPaths.HostSudoers:           {Uid: 0, Gid: 0},
					fx.transportPaths.HostBerthBin:          {Uid: 501, Gid: 0},
				})
			},
			wantErrSub: "owned by uid 501",
		},
		{
			name: "CheckOwnership resolves service identity via LookupIdentity when ExpectedIdentity unset",
			mutate: func(_ *testing.T, fx *verifyFixture, v *verify.Verifier) {
				v.CheckOwnership = true
				v.LookupIdentity = func(_, _ string) (uint32, uint32, error) { return 301, 301, nil }
				v.Stat = ownershipStatWrapper(v.Stat, map[string]*syscall.Stat_t{
					fx.vmPaths.StateDir:                     {Uid: 0, Gid: 301},
					fx.vmPaths.VMDir():                      {Uid: 0, Gid: 301},
					fx.vmPaths.ClusterSpecPath():            {Uid: 0, Gid: 0},
					fx.vmPaths.OperatorSSHKeyPath():         {Uid: 0, Gid: 0},
					fx.vmPaths.PlistPath(vm.ServiceLabelVM): {Uid: 0, Gid: 0},
					fx.vmPaths.PlistPath(vm.ServiceLabelPF): {Uid: 0, Gid: 0},
					fx.vmPaths.PlistPath(vm.ServiceLabelWG): {Uid: 0, Gid: 0},
					fx.transportPaths.HostSudoers:           {Uid: 0, Gid: 0},
					fx.transportPaths.HostBerthBin:          {Uid: 0, Gid: 0},
				})
			},
			wantPass: true,
		},
		{
			name: "CheckOwnership fails on LookupIdentity error",
			mutate: func(_ *testing.T, _ *verifyFixture, v *verify.Verifier) {
				v.CheckOwnership = true
				v.LookupIdentity = func(_, _ string) (uint32, uint32, error) { return 0, 0, errors.New("no _berth") }
			},
			wantErrSub: "no _berth",
		},
		{
			name: "wrong StateDir GID fails CheckOwnership",
			mutate: func(_ *testing.T, fx *verifyFixture, v *verify.Verifier) {
				v.CheckOwnership = true
				v.ExpectedIdentity = vm.HostIdentity{RootUID: 0, WheelGID: 0, ServiceUID: 300, ServiceGID: 300}
				v.Stat = ownershipStatWrapper(v.Stat, map[string]*syscall.Stat_t{
					fx.vmPaths.StateDir: {Uid: 0, Gid: 0},
				})
			},
			wantErrSub: "owned by 0:0, want 0:300",
		},
		{
			name: "wrong cluster-spec UID fails CheckOwnership",
			mutate: func(_ *testing.T, fx *verifyFixture, v *verify.Verifier) {
				v.CheckOwnership = true
				v.ExpectedIdentity = vm.HostIdentity{RootUID: 0, WheelGID: 0, ServiceUID: 300, ServiceGID: 300}
				v.Stat = ownershipStatWrapper(v.Stat, map[string]*syscall.Stat_t{
					fx.vmPaths.StateDir:          {Uid: 0, Gid: 300},
					fx.vmPaths.VMDir():           {Uid: 0, Gid: 300},
					fx.vmPaths.ClusterSpecPath(): {Uid: 501, Gid: 0},
				})
			},
			wantErrSub: "owned by 501:0, want 0:0",
		},
		{
			name: "wrong LaunchDaemon plist GID fails CheckOwnership",
			mutate: func(_ *testing.T, fx *verifyFixture, v *verify.Verifier) {
				v.CheckOwnership = true
				v.ExpectedIdentity = vm.HostIdentity{RootUID: 0, WheelGID: 0, ServiceUID: 300, ServiceGID: 300}
				v.Stat = ownershipStatWrapper(v.Stat, map[string]*syscall.Stat_t{
					fx.vmPaths.StateDir:                     {Uid: 0, Gid: 300},
					fx.vmPaths.VMDir():                      {Uid: 0, Gid: 300},
					fx.vmPaths.ClusterSpecPath():            {Uid: 0, Gid: 0},
					fx.vmPaths.OperatorSSHKeyPath():         {Uid: 0, Gid: 0},
					fx.vmPaths.PlistPath(vm.ServiceLabelVM): {Uid: 0, Gid: 0},
					fx.vmPaths.PlistPath(vm.ServiceLabelPF): {Uid: 0, Gid: 300},
					fx.vmPaths.PlistPath(vm.ServiceLabelWG): {Uid: 0, Gid: 0},
				})
			},
			wantErrSub: "owned by 0:300, want 0:0",
		},
		{
			name: "missing syscall.Stat_t fails CheckOwnership",
			mutate: func(_ *testing.T, fx *verifyFixture, v *verify.Verifier) {
				v.CheckOwnership = true
				v.ExpectedIdentity = vm.HostIdentity{RootUID: 0, WheelGID: 0, ServiceUID: 300, ServiceGID: 300}
				orig := v.Stat
				v.Stat = func(path string) (os.FileInfo, error) {
					info, err := orig(path)
					if err != nil {
						return nil, err
					}
					if path == fx.vmPaths.StateDir {
						return fakeFileInfo{name: info.Name(), mode: info.Mode(), sys: nil}, nil
					}
					return info, nil
				}
			},
			wantErrSub: "cannot inspect uid/gid ownership",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			v := fx.verifier()
			if tc.mutate != nil {
				tc.mutate(t, fx, v)
			}
			rep, err := v.Run(context.Background(), verify.GateVH0)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}

func TestGateVH1(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture, v *verify.Verifier)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "confined _berth vfkit passes",
			wantPass: true,
		},
		{
			name: "ps execution failure fails",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.psErr = errors.New("ps error")
			},
			wantErrSub: "query running processes",
		},
		{
			name: "no vfkit process fails",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.psOut = "root 1 /sbin/launchd\n"
			},
			wantErrSub: "found 0",
		},
		{
			name: "vfkit running as root fails",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.psOut = strings.Replace(fx.psOut, "_berth", "root", 1)
			},
			wantErrSub: `runs as "root"`,
		},
		{
			name: "virtio-fs host mount rejected",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.psOut = strings.TrimSpace(fx.psOut) + " --device virtio-fs,sharedDir=/Users/host,mountTag=share\n"
			},
			wantErrSub: "host mount",
		},
		{
			name: "nested flag rejected",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.psOut = strings.TrimSpace(fx.psOut) + " --nested\n"
			},
			wantErrSub: "--nested",
		},
		{
			name: "efi create flag rejected",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.psOut = strings.Replace(fx.psOut, "efi-vars.bin", "efi-vars.bin,create", 1)
			},
			wantErrSub: ",create",
		},
		{
			name: "dual NIC rejected",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.psOut = strings.TrimSpace(fx.psOut) + " --device virtio-net,nat,mac=52:54:00:0a:0b:0d\n"
			},
			wantErrSub: "found 2",
		},
		{
			name: "non-nat virtio-net rejected",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.psOut = strings.Replace(fx.psOut, "virtio-net,nat", "virtio-net,unixSocketPath=/tmp/x", 1)
			},
			wantErrSub: "virtio-net,nat",
		},
		{
			name: "regular file at vfkit.sock rejected",
			mutate: func(_ *testing.T, fx *verifyFixture, v *verify.Verifier) {
				v.Stat = func(path string) (os.FileInfo, error) {
					if path == fx.vmPaths.VFKitSocketPath() {
						return fakeFileInfo{name: "vfkit.sock", mode: 0o600}, nil
					}
					return os.Lstat(path)
				}
			},
			wantErrSub: "S_IFSOCK",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			v := fx.verifier()
			if tc.mutate != nil {
				tc.mutate(t, fx, v)
			}
			rep, err := v.Run(context.Background(), verify.GateVH1)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}

func TestGateVH2(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "all 3 launchdaemons and active utun pass",
			wantPass: true,
		},
		{
			name: "unloaded launchdaemon fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.launchctlErr["system/io.berth.pf"] = errors.New("Could not find service")
			},
			wantErrSub: "launchctl print system/io.berth.pf",
		},
		{
			name: "loaded but non-running daemon fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.launchctlOut["system/io.berth.vm"] = "system/io.berth.vm = {\n\tstate = waiting\n}\n"
			},
			wantErrSub: "not running",
		},
		{
			name: "invalid wg.utun name fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				writeFileWithMode(t, fx.transportPaths.WGUtun, []byte("en0\n"), 0o644)
			},
			wantErrSub: "invalid utun",
		},
		{
			name: "missing wg.utun file fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				require.NoError(t, os.Remove(fx.transportPaths.WGUtun))
			},
			wantErrSub: "read ",
		},
		{
			name: "zero handshake fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.wgShowHostOut = fmt.Sprintf("(hidden)\t%s\t0\toff\n%s\t(none)\t192.168.64.2:51820\t10.99.0.1/32,10.99.1.0/24\t0\t0\t0\t25\n",
					fx.hostPub, fx.guestPub)
			},
			wantErrSub: "no completed handshake",
		},
		{
			name: "wrong persistent keepalive fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.wgShowHostOut = fmt.Sprintf("(hidden)\t%s\t0\toff\n%s\t(none)\t192.168.64.2:51820\t10.99.0.1/32,10.99.1.0/24\t1700000100\t10\t10\toff\n",
					fx.hostPub, fx.guestPub)
			},
			wantErrSub: "PersistentKeepalive",
		},
		{
			name: "mismatched guest pubkey fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				other := testWGKey(t, 99)
				fx.wgShowHostOut = fmt.Sprintf("(hidden)\t%s\t0\toff\n%s\t(none)\t192.168.64.2:51820\t10.99.0.1/32,10.99.1.0/24\t1700000100\t10\t10\t25\n",
					fx.hostPub, other)
			},
			wantErrSub: "expected guest key",
		},
		{
			name: "wg show error fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.wgShowHostErr = errors.New("wg failed")
			},
			wantErrSub: "wg show utun7 dump",
		},
		{
			name: "zero peers on host utun fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.wgShowHostOut = fmt.Sprintf("(hidden)\t%s\t0\toff\n", fx.hostPub)
			},
			wantErrSub: "want 1 guest peer",
		},
		{
			name: "empty AllowedIPs on host utun fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.wgShowHostOut = fmt.Sprintf("(hidden)\t%s\t0\toff\n%s\t(none)\t192.168.64.2:51820\t(none)\t1700000100\t10\t10\t25\n",
					fx.hostPub, fx.guestPub)
			},
			wantErrSub: "missing AllowedIPs",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			if tc.mutate != nil {
				tc.mutate(t, fx)
			}
			rep, err := fx.verifier().Run(context.Background(), verify.GateVH2)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}

func TestGateVN1(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "closed ingress fail-closed pf passes",
			wantPass: true,
		},
		{
			name: "open ingress matching pf rdr and filter passes",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				writeFileWithMode(t, fx.transportPaths.IngressOpen, []byte("open\n"), 0o600)
				openAnchor, err := transport.RenderPFAnchor(fx.spec, transport.PFAnchorState{
					BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
					VMNetGateway: netip.MustParseAddr("192.168.64.1"),
					VMIP:         netip.MustParseAddr("192.168.64.2"),
					OperatorUtun: "utun7",
					IngressOpen:  true,
					IPForwarding: true,
				})
				require.NoError(t, err)
				fx.pfAnchorSrOut = openAnchor
				fx.pfAnchorSnOut = "rdr pass on en0 inet proto udp from 192.0.2.0/24 to (en0) port 51820 -> 192.168.64.2 port 51820\n"
			},
			wantPass: true,
		},
		{
			name: "pf disabled fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.pfInfoOut = "Status: Disabled\n"
			},
			wantErrSub: "pf is not enabled",
		},
		{
			name: "ingress closed but pf exposes rdr fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.pfAnchorSnOut = "rdr pass on en0 inet proto udp from 192.0.2.0/24 to (en0) port 51820 -> 192.168.64.2 port 51820\n"
			},
			wantErrSub: "ingress.open is absent",
		},
		{
			name: "ingress open but forwarding disabled fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				writeFileWithMode(t, fx.transportPaths.IngressOpen, []byte("open\n"), 0o600)
				fx.sysctlForwardOut = "0\n"
			},
			wantErrSub: "net.inet.ip.forwarding",
		},
		{
			name: "ingress open but pf closed fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				writeFileWithMode(t, fx.transportPaths.IngressOpen, []byte("open\n"), 0o600)
			},
			wantErrSub: "missing external WireGuard rules",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			if tc.mutate != nil {
				tc.mutate(t, fx)
			}
			rep, err := fx.verifier().Run(context.Background(), verify.GateVN1)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}

func TestGateVN1c(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "valid 4-chain nftables and wg0-only sshd passes",
			wantPass: true,
		},
		{
			name: "live NTP drop counter packets 53 bytes 80443 after ct state still passes",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestNFTOut = strings.Replace(
					fx.guestNFTOut,
					`oifname "eth0" udp dport 123 counter packets 0 bytes 0 drop`,
					`oifname "eth0" udp dport 123 counter packets 53 bytes 80443 drop`,
					1,
				)
			},
			wantPass: true,
		},
		{
			name: "nft SSH error fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestNFTErr = errors.New("ssh unreachable")
			},
			wantErrSub: "inspect guest nftables",
		},
		{
			name: "missing timeout set fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestNFTOut = strings.ReplaceAll(fx.guestNFTOut, "maint_apt_tcp", "other_set")
			},
			wantErrSub: `missing timeout set "maint_apt_tcp"`,
		},
		{
			name: "input chain policy accept fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestNFTOut = strings.Replace(
					fx.guestNFTOut,
					"type filter hook input priority filter; policy drop;",
					"type filter hook input priority filter; policy accept;",
					1,
				)
			},
			wantErrSub: `chain "input" does not enforce policy drop`,
		},
		{
			name: "forward chain policy accept fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestNFTOut = strings.Replace(
					fx.guestNFTOut,
					"type filter hook forward priority filter; policy drop;",
					"type filter hook forward priority filter; policy accept;",
					1,
				)
			},
			wantErrSub: `chain "forward" does not enforce policy drop`,
		},
		{
			name: "output chain policy accept fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestNFTOut = strings.Replace(
					fx.guestNFTOut,
					"type filter hook output priority filter; policy drop;",
					"type filter hook output priority filter; policy accept;",
					1,
				)
			},
			wantErrSub: `chain "output" does not enforce policy drop`,
		},
		{
			name: "ct state established preceding maintenance rules fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestNFTOut = strings.Replace(
					fx.guestNFTOut,
					"\t\toifname { \"lo\", \"wg0\" } accept\n",
					"\t\toifname { \"lo\", \"wg0\" } accept\n\t\tct state established,related accept\n",
					1,
				)
			},
			wantErrSub: "after ct state established,related",
		},
		{
			name: "numeric skuid instead of named _chrony fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestNFTOut = strings.ReplaceAll(fx.guestNFTOut, `meta skuid "_chrony"`, "meta skuid 109")
			},
			wantErrSub: "named _chrony allow rules",
		},
		{
			name: "missing _chrony NTP rule fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestNFTOut = strings.Replace(fx.guestNFTOut, `meta skuid "_chrony" oifname "eth0" udp dport 123 accept`, "", 1)
			},
			wantErrSub: "named _chrony allow rules",
		},
		{
			name: "sshd wildcard IPv4 listener fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSSOut = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
					`LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=912,fd=3))` + "\n"
			},
			wantErrSub: "disallowed address",
		},
		{
			name: "sshd wildcard IPv6 listener fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSSOut += `LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=912,fd=4))` + "\n"
			},
			wantErrSub: "disallowed address",
		},
		{
			name: "missing sshd listener fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSSOut = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
			},
			wantErrSub: "not found",
		},
		{
			name: "missing table inet berth fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestNFTOut = "table inet other {}"
			},
			wantErrSub: "missing table inet berth",
		},
		{
			name: "missing flags timeout fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestNFTOut = strings.Replace(fx.guestNFTOut, "flags timeout", "", 1)
			},
			wantErrSub: "missing flags timeout",
		},
		{
			name: "missing prerouting chain fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestNFTOut = strings.Replace(fx.guestNFTOut, "chain prerouting {", "chain ignored {", 1)
			},
			wantErrSub: "missing chain prerouting",
		},
		{
			name: "non-sshd process on port 22 fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSSOut = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
					`LISTEN 0 128 10.99.0.1:22 0.0.0.0:* users:(("nc",pid=100,fd=3))` + "\n"
			},
			wantErrSub: "non-sshd",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			if tc.mutate != nil {
				tc.mutate(t, fx)
			}
			rep, err := fx.verifier().Run(context.Background(), verify.GateVN1c)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}

func TestGateVN1d(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "closed ingress operator-only wg0 passes",
			wantPass: true,
		},
		{
			name: "closed ingress deriving host pubkey from privkey passes",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				require.NoError(t, os.Remove(fx.transportPaths.HostWGPublicKey))
			},
			wantPass: true,
		},
		{
			name: "open ingress matching enrolled peer passes",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				writeFileWithMode(t, fx.transportPaths.IngressOpen, []byte("open\n"), 0o600)
				fx.guestWGDumpOut += fx.peerPub + "\t(none)\t192.0.2.50:51820\t10.99.0.10/32\t1700000100\t128\t128\toff\n"
			},
			wantPass: true,
		},
		{
			name: "closed ingress leaking enrolled peer fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestWGDumpOut += fx.peerPub + "\t(none)\t192.0.2.50:51820\t10.99.0.10/32\t1700000100\t128\t128\toff\n"
			},
			wantErrSub: "unexpected peer",
		},
		{
			name: "open ingress missing enrolled peer fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				writeFileWithMode(t, fx.transportPaths.IngressOpen, []byte("open\n"), 0o600)
			},
			wantErrSub: "missing expected peer",
		},
		{
			name: "wrong listen port fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestWGDumpOut = strings.Replace(fx.guestWGDumpOut, "\t51820\t", "\t51821\t", 1)
			},
			wantErrSub: "listen port",
		},
		{
			name: "guest wg dump SSH error fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestWGDumpErr = errors.New("wg failed")
			},
			wantErrSub: "query guest wg0 dump",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			if tc.mutate != nil {
				tc.mutate(t, fx)
			}
			rep, err := fx.verifier().Run(context.Background(), verify.GateVN1d)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}

func TestGateVN5(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "lease sync active, maint closed, and sysctls valid passes",
			wantPass: true,
		},
		{
			name: "inactive berth-net-sync.path fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestUnitsOut = strings.Replace(
					fx.guestUnitsOut,
					"Id=berth-net-sync.path\nLoadState=loaded\nActiveState=active",
					"Id=berth-net-sync.path\nLoadState=loaded\nActiveState=inactive",
					1,
				)
			},
			wantErrSub: "berth-net-sync.path ActiveState",
		},
		{
			name: "active maint close timer fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestUnitsOut = strings.Replace(
					fx.guestUnitsOut,
					"Id=berth-maint-close.timer\nLoadState=loaded\nActiveState=inactive",
					"Id=berth-maint-close.timer\nLoadState=loaded\nActiveState=active",
					1,
				)
			},
			wantErrSub: "berth-maint-close.timer ActiveState",
		},
		{
			name: "open maint-sets.nft entries fail",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestMaintOut = "add element inet berth maint_root_tcp { 443 timeout 1200s }\n"
			},
			wantErrSub: "unexpected active maintenance entry",
		},
		{
			name: "ipv6 enabled fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSysctlOut = strings.Replace(fx.guestSysctlOut, "net.ipv6.conf.all.disable_ipv6 = 1", "net.ipv6.conf.all.disable_ipv6 = 0", 1)
			},
			wantErrSub: "net.ipv6.conf.all.disable_ipv6",
		},
		{
			name: "CIS sysctl mismatch fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSysctlOut = strings.Replace(fx.guestSysctlOut, "kernel.keys.root_maxkeys = 1000000", "kernel.keys.root_maxkeys = 200", 1)
			},
			wantErrSub: "kernel.keys.root_maxkeys",
		},
		{
			name: "wg0 rp_filter mismatch fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSysctlOut = strings.Replace(fx.guestSysctlOut, "net.ipv4.conf.wg0.rp_filter = 1", "net.ipv4.conf.wg0.rp_filter = 0", 1)
			},
			wantErrSub: "net.ipv4.conf.wg0.rp_filter",
		},
		{
			name: "accept_ra enabled fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSysctlOut = strings.Replace(fx.guestSysctlOut, "net.ipv6.conf.all.accept_ra = 0", "net.ipv6.conf.all.accept_ra = 1", 1)
			},
			wantErrSub: "net.ipv6.conf.all.accept_ra",
		},
		{
			name: "apparmor userns restriction disabled fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSysctlOut = strings.Replace(fx.guestSysctlOut, "kernel.apparmor_restrict_unprivileged_userns = 1", "kernel.apparmor_restrict_unprivileged_userns = 0", 1)
			},
			wantErrSub: "kernel.apparmor_restrict_unprivileged_userns",
		},
		{
			name: "missing sysctl key fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSysctlOut = strings.Replace(fx.guestSysctlOut, "vm.panic_on_oom = 0\n", "", 1)
			},
			wantErrSub: "vm.panic_on_oom missing",
		},
		{
			name: "systemd query SSH error fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestUnitsErr = errors.New("ssh error")
			},
			wantErrSub: "query guest systemd units",
		},
		{
			name: "mismatched guest eth0 MAC fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestEth0MACOut = "52:54:00:ff:ff:ff\n"
			},
			wantErrSub: "guest eth0 MAC",
		},
		{
			name: "guest eth0 MAC read error fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestEth0MACErr = errors.New("no such device")
			},
			wantErrSub: "read guest eth0 MAC",
		},
		{
			name: "malformed guest eth0 MAC fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestEth0MACOut = "not-a-mac\n"
			},
			wantErrSub: "parse guest eth0 MAC",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			if tc.mutate != nil {
				tc.mutate(t, fx)
			}
			rep, err := fx.verifier().Run(context.Background(), verify.GateVN5)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}
