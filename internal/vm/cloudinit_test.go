package vm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/config"
)

func TestGenerateNonce(t *testing.T) {
	a, err := GenerateNonce()
	require.NoError(t, err)
	b, err := GenerateNonce()
	require.NoError(t, err)
	assert.Len(t, a, 32)
	require.NoError(t, validateNonce(a))
	assert.NotEqual(t, a, b)

	orig := randRead
	t.Cleanup(func() { randRead = orig })
	randRead = func([]byte) (int, error) { return 0, errors.New("entropy unavailable") }
	_, err = GenerateNonce()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "entropy unavailable")
}

func TestRenderPhaseAMetaData(t *testing.T) {
	spec := testClusterSpec(t)
	nonce := "0123456789abcdef0123456789abcdef"

	meta, err := RenderPhaseAMetaData(spec, nonce)
	require.NoError(t, err)
	assert.Contains(t, meta, "instance-id: berth-berth-"+nonce)
	assert.Contains(t, meta, "local-hostname: berth\n")

	t.Run("negative cases", func(t *testing.T) {
		_, err := RenderPhaseAMetaData(nil, nonce)
		require.Error(t, err)
		_, err = RenderPhaseAMetaData(spec, "SHORT")
		require.Error(t, err)
		_, err = RenderPhaseAMetaData(spec, "0123456789abcdef;rm -rf /")
		require.Error(t, err)
	})
}

func TestRenderPhaseAUserData(t *testing.T) {
	t.Run("renders valid cloud-config with all Ubuntu 24.04 ARM64 Phase A invariants", func(t *testing.T) {
		spec := testClusterSpec(t)
		spec.VM.SnapshotURL = "https://snapshot.ubuntu.com/ubuntu/20261201T000000Z"
		spec.Kubernetes.LocalVolumes = append(spec.Kubernetes.LocalVolumes, config.LocalVolumeSpec{
			Name:         "very-long-volume-storage-name",
			SizeGiB:      4,
			MountOptions: []string{"nodev", "nosuid", "noexec", "noatime"},
			MountPath:    "/var/lib/berth/volumes/very-long-volume-storage-name",
		})
		require.NoError(t, spec.Validate())

		in := testPhaseAInputs(t)
		in.GuestWireGuardConfig = "[Interface]\nAddress = 10.99.0.1/24\n"
		in.ExtraFiles = []GuestFile{
			{Path: "/etc/tmpfiles.d/berth.conf", Mode: "0644", Content: "d /run/berth 0755 root root -\n"},
		}
		in.PostCommands = []string{"systemd-tmpfiles --create /etc/tmpfiles.d/berth.conf"}

		rendered, err := RenderPhaseAUserData(spec, in)
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(rendered, "#cloud-config\n"))

		var parsed cloudConfigDoc
		require.NoError(t, yaml.Unmarshal([]byte(rendered), &parsed))
		require.Len(t, parsed.Users, 1)
		assert.Equal(t, "berth-op", parsed.Users[0].Name)
		assert.False(t, parsed.SSHDeleteKeys)
		assert.Contains(t, rendered, "ssh_deletekeys: false")
		assert.Equal(t, in.GuestSSHHostPrivKey, parsed.SSHKeys.ED25519Private)
		assert.Equal(t, strings.TrimSpace(in.GuestSSHHostPubKey), parsed.SSHKeys.ED25519Public)
		assert.Equal(t, []string{"/usr/local/sbin/berth-phase-a.sh"}, parsed.RunCmd)

		byPath := make(map[string]cloudFileDoc, len(parsed.WriteFiles))
		for _, f := range parsed.WriteFiles {
			byPath[f.Path] = f
		}
		// Host SSH keys MUST be seeded via native ssh_keys, NOT write_files!
		_, hasPrivInWriteFiles := byPath["/etc/ssh/ssh_host_ed25519_key"]
		_, hasPubInWriteFiles := byPath["/etc/ssh/ssh_host_ed25519_key.pub"]
		assert.False(t, hasPrivInWriteFiles)
		assert.False(t, hasPubInWriteFiles)

		// 10-berth-uplink.link
		linkFile, ok := byPath["/etc/systemd/network/10-berth-uplink.link"]
		require.True(t, ok)
		assert.Contains(t, linkFile.Content, "MACAddress="+spec.VM.MACAddress)
		assert.Contains(t, linkFile.Content, "Name=eth0")

		// 20-berth-eth0.network matching ONLY MACAddress
		netFile, ok := byPath["/etc/systemd/network/20-berth-eth0.network"]
		require.True(t, ok)
		assert.Contains(t, netFile.Content, "MACAddress="+spec.VM.MACAddress)
		assert.NotContains(t, netFile.Content, "Name=eth0")
		assert.Contains(t, netFile.Content, "DHCP=ipv4")
		assert.Contains(t, netFile.Content, "LinkLocalAddressing=no")

		// Cloud-init network disable & wait-online override & journald cap
		assert.Contains(t, byPath["/etc/cloud/cloud.cfg.d/99-disable-network-config.cfg"].Content, "network: {config: disabled}")
		assert.Contains(t, byPath["/etc/systemd/system/systemd-networkd-wait-online.service.d/berth.conf"].Content, "--interface=eth0:routable")
		assert.Contains(t, byPath["/etc/systemd/journald.conf.d/berth.conf"].Content, "SystemMaxUse=256M")

		// All 6 CIS sysctls + userns + rp_filter + disable_ipv6 + accept_ra
		cis := byPath["/etc/sysctl.d/90-berth-cis.conf"].Content
		for _, line := range []string{
			"vm.panic_on_oom=0",
			"vm.overcommit_memory=1",
			"kernel.panic=10",
			"kernel.panic_on_oops=1",
			"kernel.keys.root_maxkeys=1000000",
			"kernel.keys.root_maxbytes=25000000",
			"kernel.apparmor_restrict_unprivileged_userns=1",
			"net.ipv4.ip_forward=1",
			"net.ipv4.conf.all.rp_filter=0",
			"net.ipv4.conf.default.rp_filter=0",
			"-net.ipv4.conf.wg0.rp_filter=1",
			"-net.ipv4.conf.eth0.rp_filter=1",
			"net.ipv6.conf.all.disable_ipv6=1",
			"net.ipv6.conf.default.disable_ipv6=1",
			"-net.ipv6.conf.eth0.disable_ipv6=1",
			"net.ipv6.conf.all.accept_ra=0",
			"net.ipv6.conf.default.accept_ra=0",
		} {
			assert.Contains(t, cis, line)
		}

		// SSH daemon bound exclusively to guest VPN IP with full hardening directives + HostKey
		sshdCfg := byPath["/etc/ssh/sshd_config.d/90-berth.conf"].Content
		for _, line := range []string{
			"AddressFamily inet",
			"ListenAddress 10.99.0.1",
			"Port 22",
			"HostKey /etc/ssh/ssh_host_ed25519_key",
			"AllowUsers berth-op",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"KbdInteractiveAuthentication no",
			"PubkeyAuthentication yes",
			"AllowTcpForwarding no",
			"AllowAgentForwarding no",
			"X11Forwarding no",
			"PermitTunnel no",
		} {
			assert.Contains(t, sshdCfg, line)
		}
		assert.Contains(t, byPath["/etc/systemd/system/ssh.service.d/berth.conf"].Content, "Requires=wg-quick@wg0.service")
		assert.Equal(t, "0600", byPath["/etc/wireguard/wg0.conf"].Permissions)
		assert.Equal(t, "0644", byPath["/etc/tmpfiles.d/berth.conf"].Permissions)

		// Single set -euo pipefail Phase A script checks
		script := byPath["/usr/local/sbin/berth-phase-a.sh"].Content
		assert.Contains(t, script, "set -euo pipefail")
		assert.Contains(t, script, "tune2fs -m 1")
		assert.Contains(t, script, "crashkernel")
		assert.Contains(t, script, "apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service")
		assert.NotContains(t, script, "Check-Valid-Until")
		assert.Contains(t, script, "grep -qF 'https://snapshot.ubuntu.com/ubuntu/20261201T000000Z' /etc/apt/sources.list.d/ubuntu.sources")
		assert.Contains(t, script, "apt-get -o DPkg::Lock::Timeout=120 update")
		assert.Contains(t, script, "apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends")
		assert.Contains(t, script, "wireguard-tools chrony nftables conntrack")
		assert.Contains(t, script, `linux-tools-common linux-tools-virtual linux-tools-generic "linux-tools-$(uname -r)"`)
		assert.Contains(t, script, "systemctl disable --now systemd-resolved.service")
		assert.Contains(t, script, "rm -f /etc/resolv.conf")
		assert.Contains(t, script, "ip route show default")
		assert.Contains(t, script, "rm -f /etc/netplan/50-cloud-init.yaml")
		assert.Contains(t, script, "update-initramfs -u")
		assert.Contains(t, script, "udevadm settle")
		assert.Contains(t, script, "/dev/disk/by-id/virtio-berth-vol-0")
		assert.Contains(t, script, "/dev/disk/by-id/virtio-berth-vol-1")
		assert.NotContains(t, script, "/dev/vdb")
		assert.Contains(t, script, "blkid -p \"$vol_dev\" >/dev/null 2>&1 || rc=$?")
		assert.Contains(t, script, "if [ \"$rc\" -ne 2 ]")
		assert.Contains(t, script, "mkfs.ext4 -m 1 -L 'berth-data' \"$vol_dev\"")
		assert.NotContains(t, script, "mkfs.ext4 -F")
		assert.Contains(t, script, "/var/lib/berth/volumes/data ext4 nodev,nosuid,noexec 0 2")
		assert.Contains(t, script, "/var/lib/berth/volumes/very-long-volume-storage-name ext4 noatime,nodev,nosuid,noexec 0 2")
		assert.NotContains(t, script, "defaults,")
		assert.NotContains(t, script, "nofail")
		assert.Contains(t, script, "systemd-tmpfiles --create /etc/tmpfiles.d/berth.conf")
		assert.Contains(t, script, "bpftool version >/dev/null")
		assert.Contains(t, script, "test -f /run/cloud-init/status.json")
		assert.Contains(t, script, "ip -o link show")
		assert.Contains(t, script, "test -n \"$matched_ifaces\"")
		assert.Contains(t, script, "test -f /etc/systemd/network/10-berth-uplink.link")
		assert.NotContains(t, script, "test \"$matched_ifaces\" = \"eth0\"")
		assert.Contains(t, script, "touch /etc/cloud/cloud-init.disabled")
		assert.Contains(t, script, "BERTH_PHASE_A_OK="+in.CompletionNonce)
		assert.Contains(t, script, "/dev/hvc0")
		assert.Contains(t, script, "/dev/ttyAMA0")
		assert.Contains(t, script, "systemctl poweroff")

		// Ordering invariants:
		// 1. systemd-resolved disabled strictly AFTER apt-get install.
		aptIdx := strings.Index(script, "apt-get -o DPkg::Lock::Timeout=120 install")
		resolvedIdx := strings.Index(script, "systemctl disable --now systemd-resolved.service")
		assert.Positive(t, aptIdx)
		assert.Less(t, aptIdx, resolvedIdx)

		// 2. update-initramfs -u runs BEFORE systemctl poweroff.
		initramfsIdx := strings.Index(script, "update-initramfs -u")
		poweroffIdx := strings.Index(script, "systemctl poweroff")
		assert.Positive(t, initramfsIdx)
		assert.Less(t, initramfsIdx, poweroffIdx)

		// 3. cloud-init.disabled created BEFORE BERTH_PHASE_A_OK and poweroff.
		disableCIIdx := strings.Index(script, "touch /etc/cloud/cloud-init.disabled")
		nonceIdx := strings.Index(script, "BERTH_PHASE_A_OK="+in.CompletionNonce)
		assert.Positive(t, disableCIIdx)
		assert.Less(t, disableCIIdx, nonceIdx)
		assert.Less(t, nonceIdx, poweroffIdx)

		// Ext4 label length stays <= 16 bytes even for long volume names.
		assert.LessOrEqual(t, len(fsLabelForVolume("very-long-volume-storage-name")), maxExt4LabelLen)
	})

	t.Run("negative validation cases", func(t *testing.T) {
		spec := testClusterSpec(t)
		cases := []struct {
			name   string
			mutate func(*PhaseAInputs)
		}{
			{name: "empty operator SSH key", mutate: func(in *PhaseAInputs) { in.OperatorSSHPublicKey = "" }},
			{name: "multiline operator SSH key", mutate: func(in *PhaseAInputs) { in.OperatorSSHPublicKey = "ssh-ed25519 AAAA\nevil" }},
			{name: "empty guest host private key", mutate: func(in *PhaseAInputs) { in.GuestSSHHostPrivKey = "" }},
			{name: "empty guest host pub key", mutate: func(in *PhaseAInputs) { in.GuestSSHHostPubKey = "" }},
			{name: "invalid nonce chars", mutate: func(in *PhaseAInputs) { in.CompletionNonce = "ZZZZZZZZZZZZZZZZ" }},
			{name: "NUL in wg config", mutate: func(in *PhaseAInputs) { in.GuestWireGuardConfig = "bad\x00cfg" }},
			{name: "relative extra file path", mutate: func(in *PhaseAInputs) {
				in.ExtraFiles = []GuestFile{{Path: "etc/foo", Mode: "0644", Content: "x"}}
			}},
			{name: "invalid extra file mode", mutate: func(in *PhaseAInputs) {
				in.ExtraFiles = []GuestFile{{Path: "/etc/foo", Mode: "0999", Content: "x"}}
			}},
			{name: "duplicate extra file path", mutate: func(in *PhaseAInputs) {
				in.ExtraFiles = []GuestFile{
					{Path: "/etc/foo", Mode: "0644", Content: "a"},
					{Path: "/etc/foo", Mode: "0644", Content: "b"},
				}
			}},
			{name: "colliding reserved Phase A path", mutate: func(in *PhaseAInputs) {
				in.ExtraFiles = []GuestFile{{Path: "/etc/sysctl.d/90-berth-cis.conf", Mode: "0644", Content: "override"}}
			}},
			{name: "empty post command", mutate: func(in *PhaseAInputs) { in.PostCommands = []string{"  "} }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				in := testPhaseAInputs(t)
				tc.mutate(&in)
				_, err := RenderPhaseAUserData(spec, in)
				require.Error(t, err)
			})
		}

		_, err := RenderPhaseAUserData(nil, testPhaseAInputs(t))
		require.Error(t, err)
	})
}

func TestBuildCIDATAISO(t *testing.T) {
	t.Run("writes seed files, invokes hdiutil, verifies ISO root entries, and applies 0400 custody", func(t *testing.T) {
		paths := testHostPaths(t)
		require.NoError(t, PreparePhaseADir(paths, testIdentity(), nil))
		rec := &chownRecorder{}

		runner := &fakeCmdRunner{
			handler: func(_ context.Context, name string, args ...string) ([]byte, error) {
				switch name {
				case hdiutilPath:
					assert.Equal(t, []string{
						"makehybrid", "-iso", "-joliet", "-iso-volume-name", "CIDATA",
						"-o", paths.PhaseASeedISOPath(), paths.PhaseASeedDir(),
					}, args)
					require.NoError(t, os.WriteFile(paths.PhaseASeedISOPath(), []byte("fake-iso"), 0o600))
					return []byte("created"), nil
				case tarPath:
					assert.Equal(t, []string{"-tf", paths.PhaseASeedISOPath()}, args)
					return []byte("./meta-data\n./user-data\n"), nil
				default:
					return nil, errors.New("unexpected command: " + name)
				}
			},
		}

		require.NoError(t, BuildCIDATAISO(
			context.Background(),
			runner,
			paths.PhaseASeedDir(),
			paths.PhaseASeedISOPath(),
			"instance-id: test\n",
			"#cloud-config\n",
			testIdentity(),
			rec.fn(),
		))

		info, err := os.Lstat(paths.PhaseASeedISOPath())
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o400), info.Mode().Perm())
		call, ok := rec.lastFor(paths.PhaseASeedISOPath())
		require.True(t, ok)
		assert.Equal(t, 499, call.uid)
		assert.Equal(t, 0, call.gid)
	})

	t.Run("negative cases", func(t *testing.T) {
		paths := testHostPaths(t)
		require.NoError(t, PreparePhaseADir(paths, testIdentity(), nil))

		require.Error(t, BuildCIDATAISO(context.Background(), nil, paths.PhaseASeedDir(), paths.PhaseASeedISOPath(), "a", "b", testIdentity(), nil))
		require.Error(t, BuildCIDATAISO(context.Background(), &fakeCmdRunner{}, "rel", paths.PhaseASeedISOPath(), "a", "b", testIdentity(), nil))
		require.Error(t, BuildCIDATAISO(context.Background(), &fakeCmdRunner{}, paths.PhaseASeedDir(), paths.PhaseASeedISOPath(), "", "b", testIdentity(), nil))

		failHDI := &fakeCmdRunner{handler: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("hdiutil failed"), errors.New("exit 1")
		}}
		require.Error(t, BuildCIDATAISO(context.Background(), failHDI, paths.PhaseASeedDir(), paths.PhaseASeedISOPath(), "m", "u", testIdentity(), nil))

		missingEntry := &fakeCmdRunner{handler: func(_ context.Context, name string, _ ...string) ([]byte, error) {
			if name == hdiutilPath {
				require.NoError(t, os.WriteFile(paths.PhaseASeedISOPath(), []byte("iso"), 0o600))
				return nil, nil
			}
			return []byte("meta-data\n"), nil
		}}
		err := BuildCIDATAISO(context.Background(), missingEntry, paths.PhaseASeedDir(), paths.PhaseASeedISOPath(), "m", "u", testIdentity(), nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "missing root files")
	})
}

func TestCheckAndWaitForPhaseANonce(t *testing.T) {
	nonce := "0123456789abcdef0123456789abcdef"

	t.Run("matches exact marker including CRLF and rejects prefix/suffix spoofs", func(t *testing.T) {
		dir := shortTempDir(t)
		logPath := filepath.Join(dir, "console.log")

		require.NoError(t, os.WriteFile(logPath, []byte("booting...\nBERTH_PHASE_A_OK="+nonce+"extra\n"), 0o600))
		ok, err := CheckConsoleNonce(logPath, nonce)
		require.NoError(t, err)
		assert.False(t, ok)

		require.NoError(t, os.WriteFile(logPath, []byte("booting...\r\nBERTH_PHASE_A_OK="+nonce+"\r\n"), 0o600))
		ok, err = CheckConsoleNonce(logPath, nonce)
		require.NoError(t, err)
		assert.True(t, ok)

		// Handles console lines exceeding 64 KiB without bufio.Scanner token limit errors.
		hugeLine := strings.Repeat("x", 100*1024) + "\nBERTH_PHASE_A_OK=" + nonce + "\n"
		require.NoError(t, os.WriteFile(logPath, []byte(hugeLine), 0o600))
		ok, err = CheckConsoleNonce(logPath, nonce)
		require.NoError(t, err)
		assert.True(t, ok)
	})

	t.Run("WaitForPhaseANonce handles delayed creation and match", func(t *testing.T) {
		dir := shortTempDir(t)
		logPath := filepath.Join(dir, "console.log")
		clk := newFakeClock()
		ticks := 0
		clk.onSleep = func(time.Duration) {
			ticks++
			if ticks == 2 {
				_ = os.WriteFile(logPath, []byte("init...\nBERTH_PHASE_A_OK="+nonce+"\n"), 0o600)
			}
		}

		require.NoError(t, WaitForPhaseANonce(context.Background(), logPath, nonce, 10*time.Second, time.Second, clk))
		assert.Equal(t, 2, ticks)
	})

	t.Run("WaitForPhaseANonce times out cleanly and rejects bad inputs", func(t *testing.T) {
		dir := shortTempDir(t)
		logPath := filepath.Join(dir, "console.log")
		require.NoError(t, os.WriteFile(logPath, []byte("stuck...\n"), 0o600))
		clk := newFakeClock()

		err := WaitForPhaseANonce(context.Background(), logPath, nonce, 3*time.Second, time.Second, clk)
		require.ErrorIs(t, err, ErrPhaseANonceMissing)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err = WaitForPhaseANonce(ctx, logPath, nonce, 3*time.Second, time.Second, clk)
		require.ErrorIs(t, err, ErrPhaseANonceMissing)

		require.Error(t, WaitForPhaseANonce(context.Background(), "rel.log", nonce, time.Second, time.Second, clk))
		require.Error(t, WaitForPhaseANonce(context.Background(), logPath, "bad", time.Second, time.Second, clk))

		link := filepath.Join(dir, "link.log")
		require.NoError(t, os.Symlink(logPath, link))
		require.Error(t, WaitForPhaseANonce(context.Background(), link, nonce, time.Second, time.Second, clk))
	})
}
