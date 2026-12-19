package transport

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"berth.io/berth/internal/config"
)

func TestRenderGuestNFTablesInvariants(t *testing.T) {
	t.Parallel()
	spec := testClusterSpec(t)
	keys := GuestKeys{
		GuestWGPrivateKey: testWGKey(t, 1),
		HostWGPublicKey:   testWGKey(t, 2),
	}

	t.Run("lan-only grammar, ordering, timeout sets, and top-level includes", func(t *testing.T) {
		t.Parallel()
		nft, err := RenderGuestNFTables(spec, keys)
		require.NoError(t, err)

		// Table-scoped atomic replace; NEVER flush ruleset.
		assert.NotContains(t, nft, "flush ruleset")
		assert.Contains(t, nft, "table inet berth\ndelete table inet berth\n")

		// All 4 chains present with exact policies.
		assert.Contains(t, nft, "chain prerouting {\n        type filter hook prerouting priority raw; policy accept;")
		assert.Contains(t, nft, "chain input {\n        type filter hook input priority filter; policy drop;")
		assert.Contains(t, nft, "chain forward {\n        type filter hook forward priority filter; policy drop;")
		assert.Contains(t, nft, "chain output {\n        type filter hook output priority filter; policy drop;")

		// 3 kernel-expiring flags timeout sets.
		assert.Contains(t, nft, "set maint_dns_uids {\n        typeof meta skuid\n        flags timeout\n    }")
		assert.Contains(t, nft, "set maint_root_tcp {\n        type inet_service\n        flags timeout\n    }")
		assert.Contains(t, nft, "set maint_apt_tcp {\n        type inet_service\n        flags timeout\n    }")

		// Both top-level includes MUST appear strictly AFTER closing brace of table inet berth.
		tableCloseIdx := strings.LastIndex(nft, "\n}\n")
		require.Positive(t, tableCloseIdx)
		leaseIncIdx := strings.Index(nft, `include "/run/berth/lease-sets.nft"`)
		maintIncIdx := strings.Index(nft, `include "/run/berth/maint-sets.nft"`)
		assert.Greater(t, leaseIncIdx, tableCloseIdx)
		assert.Greater(t, maintIncIdx, tableCloseIdx)

		// DNS and HTTP(S) maintenance rules in chain output MUST precede ct state established,related accept.
		outputIdx := strings.Index(nft, "chain output {")
		require.Positive(t, outputIdx)
		outputSection := nft[outputIdx:]
		estIdx := strings.Index(outputSection, "ct state established,related accept")
		require.Positive(t, estIdx)
		assert.Less(t, strings.Index(outputSection, `meta skuid "_chrony" oifname "eth0" ip daddr @vmnet_gw`), estIdx)
		assert.Less(t, strings.Index(outputSection, `meta skuid @maint_dns_uids oifname "eth0"`), estIdx)
		assert.Less(t, strings.Index(outputSection, `meta skuid "root" oifname "eth0" tcp dport @maint_root_tcp`), estIdx)
		assert.Less(t, strings.Index(outputSection, `meta skuid "_apt" oifname "eth0" tcp dport @maint_apt_tcp`), estIdx)
		assert.Less(t, strings.Index(outputSection, `oifname "eth0" meta l4proto { tcp, udp } th dport 53 counter drop`), estIdx)
		assert.Less(t, strings.Index(outputSection, `oifname "eth0" tcp dport { 80, 443 } counter drop`), estIdx)

		// Two separate WireGuard destination rules; NEVER @bridge100_cidr inside an anonymous set.
		assert.Contains(t, outputSection, `oifname "eth0" ip daddr @bridge100_cidr udp sport 51820 accept`)
		assert.Contains(t, outputSection, `oifname "eth0" ip daddr 192.0.2.0/24 udp sport 51820 accept`)
		assert.NotContains(t, outputSection, `{ @bridge100_cidr`)

		// _chrony-only NTP and static .254/.200 WG ICMP echo-request.
		assert.Contains(t, outputSection, `meta skuid "_chrony" oifname "eth0" udp dport 123 accept`)
		assert.Contains(t, nft, `iifname "wg0" ip saddr { 10.99.0.254, 10.99.0.200 } icmp type echo-request accept`)
	})

	t.Run("roaming-wg widens WG output rule and custom marks validated", func(t *testing.T) {
		t.Parallel()
		roamSpec := *spec
		roamSpec.Network.Profile = config.ProfileRoamingWG
		nft, err := RenderGuestNFTables(&roamSpec, keys)
		require.NoError(t, err)
		assert.Contains(t, nft, `oifname "eth0" udp sport 51820 accept`)
		assert.NotContains(t, nft, `ip daddr @bridge100_cidr udp sport 51820`)

		badKeys := keys
		badKeys.CiliumMarkMask = "not-hex"
		_, err = RenderGuestNFTables(spec, badKeys)
		require.Error(t, err)

		_, err = RenderGuestNFTables(nil, keys)
		require.Error(t, err)
	})
}

func TestRenderGuestSSHDTmpfilesAndSudoers(t *testing.T) {
	t.Parallel()
	spec := testClusterSpec(t)

	sshd, err := RenderGuestSSHDConfig(spec)
	require.NoError(t, err)
	for _, line := range []string{
		"AddressFamily inet",
		"ListenAddress 10.99.0.1",
		"Port 22",
		"AllowUsers berth-op",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"PermitRootLogin no",
		"PubkeyAuthentication yes",
		"AllowTcpForwarding no",
		"AllowAgentForwarding no",
		"X11Forwarding no",
		"PermitTunnel no",
	} {
		assert.Contains(t, sshd, line)
	}
	_, err = RenderGuestSSHDConfig(nil)
	require.Error(t, err)

	tmpfiles := RenderGuestTmpfiles()
	assert.Contains(t, tmpfiles, "d /run/berth 0755 root root -")
	assert.Contains(t, tmpfiles, "f /run/berth/lease-sets.nft 0644 root root -")
	assert.Contains(t, tmpfiles, "f /run/berth/maint-sets.nft 0644 root root -")
	assert.Contains(t, tmpfiles, "f /run/berth-maint.lock 0600 root root -")

	guestSudo := RenderGuestSudoers()
	assert.NotContains(t, guestSudo, "*")
	assert.NotContains(t, guestSudo, "?")
	assert.NotContains(t, guestSudo, "[")
	assert.NotContains(t, guestSudo, "--timer")
	assert.Contains(t, guestSudo, `/usr/local/libexec/berth-maint open --mode pull`)
	assert.Contains(t, guestSudo, `/usr/local/libexec/berth-maint wg-peer-replace`)
	assert.Contains(t, guestSudo, `/usr/local/libexec/berth-maint k3s-config-check`)
	assert.Contains(t, guestSudo, `/usr/local/libexec/berth-maint nft-list`)
	assert.Contains(t, guestSudo, `/usr/local/libexec/berth-maint ss-tlnp`)
	assert.Contains(t, guestSudo, `/usr/local/libexec/berth-maint wg-dump`)
	assert.Contains(t, guestSudo, `/usr/local/libexec/berth-image-import`)

	hostSudo, err := RenderHostSudoers("", "")
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o440), hostSudo.Mode)
	assert.Equal(t, "/etc/sudoers.d/berth-operator", hostSudo.Path)
	assert.NotContains(t, hostSudo.Content, "*")
	assert.Contains(t, hostSudo.Content, "/usr/local/bin/berth ingress close, /usr/local/bin/berth ingress open")

	_, err = RenderHostSudoers("bad user", "")
	require.Error(t, err)
	_, err = RenderHostSudoers("operator", "relative/berth")
	require.Error(t, err)
	for _, badBin := range []string{"/usr/local/bin/berth,evil", "/usr/local/bin/berth*", "/usr/local/bin/berth:x", "/usr/local/bin/berth=1"} {
		_, err = RenderHostSudoers("operator", badBin)
		require.Error(t, err, "expected sudoers metachar rejection for %q", badBin)
	}
}

func TestRenderGuestBundleCompletenessAndShellcheck(t *testing.T) {
	t.Parallel()
	spec := testClusterSpec(t)
	keys := GuestKeys{
		GuestWGPrivateKey: testWGKey(t, 1),
		HostWGPublicKey:   testWGKey(t, 2),
		IngressOpen:       false,
	}

	artifacts, err := RenderGuestBundle(spec, keys)
	require.NoError(t, err)

	byPath := make(map[string]GuestArtifact, len(artifacts))
	for _, a := range artifacts {
		byPath[a.Path] = a
	}

	wantModes := map[string]os.FileMode{
		"/etc/wireguard/wg0.conf":                                          0o600,
		"/etc/ssh/sshd_config.d/90-berth.conf":                             0o644,
		"/etc/systemd/system/ssh.service.d/10-berth-wg.conf":               0o644,
		"/etc/tmpfiles.d/berth.conf":                                       0o644,
		"/etc/nftables.conf":                                               0o644,
		"/etc/systemd/system/nftables.service.d/10-berth.conf":             0o644,
		"/etc/systemd/system/systemd-networkd.service.d/10-berth-nft.conf": 0o644,
		"/etc/systemd/system/wg-quick@wg0.service.d/10-berth.conf":         0o644,
		"/etc/systemd/system/k3s.service.d/10-berth.conf":                  0o644,
		"/etc/systemd/system/berth-net-sync-boot.service":                  0o644,
		"/etc/systemd/system/berth-net-sync.path":                          0o644,
		"/etc/systemd/system/berth-net-sync.service":                       0o644,
		"/etc/systemd/system/berth-maint-close.service":                    0o644,
		"/etc/systemd/system/berth-maint-close.timer":                      0o644,
		"/etc/systemd/system/berth-maint-apt.service":                      0o644,
		"/usr/local/libexec/berth-nft-reload":                              0o755,
		"/usr/local/libexec/berth-net-sync":                                0o755,
		"/usr/local/libexec/berth-maint":                                   0o755,
		"/usr/local/libexec/berth-image-import":                            0o755,
		"/etc/sudoers.d/berth-op":                                          0o440,
	}
	for path, wantMode := range wantModes {
		art, ok := byPath[path]
		require.True(t, ok, "missing artifact %s", path)
		assert.Equal(t, wantMode, art.Mode, "mode mismatch for %s", path)
		assert.NotEmpty(t, art.Content, "empty artifact %s", path)
	}

	assert.Contains(t, byPath["/etc/systemd/system/berth-net-sync-boot.service"].Content, "RemainAfterExit=yes")
	assert.Contains(t, byPath["/etc/systemd/system/berth-net-sync.service"].Content, "RemainAfterExit=no")
	assert.Contains(t, byPath["/etc/systemd/system/berth-net-sync.service"].Content, "StartLimitIntervalSec=0")
	assert.Contains(t, byPath["/etc/systemd/system/berth-maint-close.timer"].Content, "OnActiveSec=30m")
	assert.Contains(t, byPath["/etc/systemd/system/berth-maint-close.timer"].Content, "AccuracySec=1s")
	assert.Contains(t, byPath["/etc/systemd/system/nftables.service.d/10-berth.conf"].Content, "ExecStop=\n")
	assert.Contains(t, byPath["/etc/systemd/system/nftables.service.d/10-berth.conf"].Content, "/usr/bin/flock /run/berth-maint.lock /usr/local/libexec/berth-nft-reload")
	for _, scriptPath := range []string{
		"/usr/local/libexec/berth-nft-reload",
		"/usr/local/libexec/berth-net-sync",
		"/usr/local/libexec/berth-maint",
		"/usr/local/libexec/berth-image-import",
	} {
		assert.Contains(t, byPath[scriptPath].Content, "umask 077", "missing umask 077 in %s", scriptPath)
	}

	// Negative checks: nil spec, invalid spec, missing keys, invalid Cilium mark.
	_, err = RenderGuestBundle(nil, keys)
	require.Error(t, err)
	badSpec := *spec
	badSpec.APIVersion = "wrong/v1"
	_, err = RenderGuestBundle(&badSpec, keys)
	require.Error(t, err)
	_, err = RenderGuestBundle(spec, GuestKeys{})
	require.Error(t, err)
	badMarks := keys
	badMarks.CiliumMarkMask = "bad"
	_, err = RenderGuestBundle(spec, badMarks)
	require.Error(t, err)

	// Verify EVERY generated guest shell script passes shellcheck -S warning.
	shellcheckBin, err := exec.LookPath("shellcheck")
	if err != nil {
		shellcheckBin = "/opt/homebrew/bin/shellcheck"
	}
	if _, statErr := os.Stat(shellcheckBin); statErr != nil {
		t.Skip("shellcheck binary not installed")
	}

	tmpDir := t.TempDir()
	for _, art := range artifacts {
		if art.Mode != 0o755 {
			continue
		}
		scriptPath := filepath.Join(tmpDir, filepath.Base(art.Path)+".sh")
		require.NoError(t, os.WriteFile(scriptPath, []byte(art.Content), 0o600))
		//nolint:gosec // Test runs local shellcheck binary on temp script files generated by RenderGuestBundle.
		out, scErr := exec.CommandContext(context.Background(), shellcheckBin, "-S", "warning", scriptPath).CombinedOutput()
		require.NoErrorf(t, scErr, "shellcheck failed for %s:\n%s", art.Path, string(out))
	}
}

func TestBerthMaintReadOnlyVerificationSubcommands(t *testing.T) {
	t.Parallel()
	spec := testClusterSpec(t)
	script, err := renderBerthMaintScript(spec)
	require.NoError(t, err)

	assert.Contains(t, script, "/usr/sbin/nft -u list table inet berth")
	assert.Contains(t, script, "/usr/sbin/nft list chain ip nat CILIUM_POST_nat")
	assert.NotContains(t, script, "/usr/sbin/nft list ruleset")
	assert.Contains(t, script, "ss -tlnp")
	assert.Contains(t, script, `NR==1{$1="(hidden)"}`)

	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "bin")
	require.NoError(t, os.MkdirAll(binDir, 0o750))
	scriptPath := filepath.Join(tmpDir, "berth-maint")
	//nolint:gosec // Temp test script must be executable to exercise subcommand argument validation.
	require.NoError(t, os.WriteFile(scriptPath, []byte(script), 0o700))

	secretPrivKey := testWGKey(t, 99)
	pubKey := testWGKey(t, 1)
	peerPub := testWGKey(t, 2)
	wgStub := "#!/usr/bin/env bash\nprintf '%s\\t%s\\t51820\\toff\\n%s\\t(none)\\t(none)\\t10.99.0.254/32\\t0\\t0\\t0\\t25\\n' " +
		secretPrivKey + " " + pubKey + " " + peerPub + "\n"
	ssStub := "#!/usr/bin/env bash\nprintf 'State Recv-Q Send-Q Local Address:Port\\nLISTEN 0 128 10.99.0.1:22\\n'\n"
	//nolint:gosec // Temp stub binaries in t.TempDir() for isolated shell execution test.
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "wg"), []byte(wgStub), 0o700))
	//nolint:gosec // Temp stub binaries in t.TempDir() for isolated shell execution test.
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "ss"), []byte(ssStub), 0o700))

	env := []string{"PATH=" + binDir + ":/usr/bin:/bin"}

	t.Run("wg-dump masks column 1 private key and preserves peer data", func(t *testing.T) {
		t.Parallel()
		//nolint:gosec // Executes generated berth-maint script inside t.TempDir().
		cmd := exec.CommandContext(context.Background(), "/bin/bash", scriptPath, "wg-dump")
		cmd.Env = env
		out, runErr := cmd.CombinedOutput()
		require.NoError(t, runErr, "wg-dump failed: %s", string(out))
		assert.NotContains(t, string(out), secretPrivKey)
		assert.True(t, strings.HasPrefix(string(out), "(hidden)\t"+pubKey+"\t51820\toff\n"))
		dump, parseErr := ParseWGDump(string(out))
		require.NoError(t, parseErr)
		assert.Equal(t, pubKey, dump.PublicKey)
		require.Len(t, dump.Peers, 1)
		assert.Equal(t, peerPub, dump.Peers[0].PublicKey)
	})

	t.Run("ss-tlnp runs zero-arg listener check", func(t *testing.T) {
		t.Parallel()
		//nolint:gosec // Executes generated berth-maint script inside t.TempDir().
		cmd := exec.CommandContext(context.Background(), "/bin/bash", scriptPath, "ss-tlnp")
		cmd.Env = env
		out, runErr := cmd.CombinedOutput()
		require.NoError(t, runErr, "ss-tlnp failed: %s", string(out))
		assert.Contains(t, string(out), "10.99.0.1:22")
	})

	t.Run("rejects any extra arguments on k3s-config-check, nft-list, ss-tlnp, and wg-dump", func(t *testing.T) {
		t.Parallel()
		for _, subcmd := range []string{"k3s-config-check", "nft-list", "ss-tlnp", "wg-dump"} {
			t.Run(subcmd, func(t *testing.T) {
				t.Parallel()
				//nolint:gosec // Executes generated berth-maint script inside t.TempDir().
				cmd := exec.CommandContext(context.Background(), "/bin/bash", scriptPath, subcmd, "extra-arg")
				cmd.Env = env
				out, runErr := cmd.CombinedOutput()
				require.Error(t, runErr)
				assert.Contains(t, string(out), "accepts no arguments")
			})
		}
	})
}
