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
)

type scriptSandbox struct {
	root    string
	binDir  string
	logFile string
}

func newScriptSandbox(t *testing.T) *scriptSandbox {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	for _, sub := range []string{
		"bin",
		"run/berth",
		"run/systemd/system",
		"run/systemd/netif/leases",
		"etc/wireguard",
		"var/lib/berth/image-pins",
		"proc",
		"sys/class/net/eth0",
	} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, sub), 0o750))
	}
	sb := &scriptSandbox{
		root:    root,
		binDir:  binDir,
		logFile: filepath.Join(root, "calls.log"),
	}
	// Default uptime = 1000.00 seconds.
	require.NoError(t, os.WriteFile(filepath.Join(root, "proc/uptime"), []byte("1000.00 0.00\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "etc/nftables.conf"), []byte("table inet berth {}\n"), 0o600))

	sb.writeStub(t, "flock", "#!/bin/sh\nexit 0\n")
	sb.writeStub(t, "sha256sum", "#!/bin/sh\nexec /usr/bin/shasum -a 256 \"$@\"\n")
	sb.writeStub(t, "id", "#!/bin/sh\nif [ \"$1\" = \"-u\" ] && [ \"$2\" = \"_apt\" ]; then echo 42; exit 0; fi\nexec /usr/bin/id \"$@\"\n")
	sb.writeStub(t, "nft", "#!/bin/sh\nprintf 'nft %s\\n' \"$*\" >> "+sb.logFile+"\nexit 0\n")
	sb.writeStub(t, "systemctl", "#!/bin/sh\nprintf 'systemctl %s\\n' \"$*\" >> "+sb.logFile+"\nexit 0\n")
	sb.writeStub(t, "ss", "#!/bin/sh\nprintf 'ss %s\\n' \"$*\" >> "+sb.logFile+"\nexit 0\n")
	sb.writeStub(t, "conntrack", "#!/bin/sh\nprintf 'conntrack %s\\n' \"$*\" >> "+sb.logFile+"\nexit 0\n")
	return sb
}

func (s *scriptSandbox) writeStub(t *testing.T, name, body string) {
	t.Helper()
	//nolint:gosec // Test stub executable strictly inside t.TempDir().
	require.NoError(t, os.WriteFile(filepath.Join(s.binDir, name), []byte(body), 0o700))
}

func (s *scriptSandbox) installScript(t *testing.T, name, raw string) string {
	t.Helper()
	rewritten := strings.NewReplacer(
		"/usr/sbin/nft", filepath.Join(s.binDir, "nft"),
		"/usr/bin/flock", filepath.Join(s.binDir, "flock"),
		"/run/berth-maint.lock", filepath.Join(s.root, "run/berth-maint.lock"),
		"/run/berth-image.lock", filepath.Join(s.root, "run/berth-image.lock"),
		"/run/berth", filepath.Join(s.root, "run/berth"),
		"/run/systemd/system", filepath.Join(s.root, "run/systemd/system"),
		"/run/systemd/netif/leases", filepath.Join(s.root, "run/systemd/netif/leases"),
		"/etc/nftables.conf", filepath.Join(s.root, "etc/nftables.conf"),
		"/etc/wireguard", filepath.Join(s.root, "etc/wireguard"),
		"/etc/.resolv.conf.berth-XXXXXX", filepath.Join(s.root, "etc/.resolv.conf.berth-XXXXXX"),
		"/etc/resolv.conf", filepath.Join(s.root, "etc/resolv.conf"),
		"/var/lib/berth/image-pins", filepath.Join(s.root, "var/lib/berth/image-pins"),
		"/proc/uptime", filepath.Join(s.root, "proc/uptime"),
		"/sys/class/net/eth0", filepath.Join(s.root, "sys/class/net/eth0"),
	).Replace(raw)
	dst := filepath.Join(s.root, name)
	//nolint:gosec // Test script strictly inside t.TempDir().
	require.NoError(t, os.WriteFile(dst, []byte(rewritten), 0o700))
	return dst
}

func (s *scriptSandbox) run(t *testing.T, scriptPath, stdin string, args ...string) (string, error) {
	t.Helper()
	bashBin := "/bin/bash"
	if _, err := os.Stat("/opt/homebrew/bin/bash"); err == nil {
		bashBin = "/opt/homebrew/bin/bash"
	}
	cmdArgs := append([]string{scriptPath}, args...)
	//nolint:gosec // Executes generated guest script inside isolated t.TempDir() sandbox.
	cmd := exec.CommandContext(context.Background(), bashBin, cmdArgs...)
	cmd.Env = []string{"PATH=" + s.binDir + ":/usr/bin:/bin"}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestExecutedGuestMaintAndReloadLifecycle(t *testing.T) {
	t.Parallel()
	spec := testClusterSpec(t)
	maintRaw, err := renderBerthMaintScript(spec)
	require.NoError(t, err)
	sb := newScriptSandbox(t)
	maintPath := sb.installScript(t, "berth-maint", maintRaw)
	reloadPath := sb.installScript(t, "berth-nft-reload", renderNFTReloadScript())

	require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))

	// 1. open --mode pull --ttl 600 must write trailing-newline deadline & non-empty maint-sets.nft.
	out, runErr := sb.run(t, maintPath, "", "open", "--mode", "pull", "--ttl", "600")
	require.NoError(t, runErr, "open failed: %s", out)

	deadlineBytes, err := os.ReadFile(filepath.Join(sb.root, "run/berth/maint.deadline"))
	require.NoError(t, err)
	assert.Equal(t, "pull 1600\n", string(deadlineBytes), "deadline file must have trailing newline")

	// 2. berth-nft-reload at t=1100s MUST preserve open deadline (rem=500s), NOT wipe maint-sets.nft!
	require.NoError(t, os.WriteFile(filepath.Join(sb.root, "proc/uptime"), []byte("1100.00 0.00\n"), 0o600))
	out, runErr = sb.run(t, reloadPath, "")
	require.NoError(t, runErr, "berth-nft-reload failed: %s", out)
	setsBytes, err := os.ReadFile(filepath.Join(sb.root, "run/berth/maint-sets.nft"))
	require.NoError(t, err)
	assert.Contains(t, string(setsBytes), "maint_dns_uids { 0 timeout 500s }")
	assert.Contains(t, string(setsBytes), "maint_root_tcp { 443 timeout 500s }")

	// 3. Early close --timer at t=1200s (< 1600s) MUST re-arm timer for 400s instead of closing!
	require.NoError(t, os.WriteFile(filepath.Join(sb.root, "proc/uptime"), []byte("1200.00 0.00\n"), 0o600))
	out, runErr = sb.run(t, maintPath, "", "close", "--timer")
	require.NoError(t, runErr, "early close --timer failed: %s", out)
	assert.True(t, fileExists(filepath.Join(sb.root, "run/berth/maint.deadline")), "early close --timer must not delete active deadline")
	ttlDropIn, err := os.ReadFile(filepath.Join(sb.root, "run/systemd/system/berth-maint-close.timer.d/10-ttl.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(ttlDropIn), "OnActiveSec=400s\n")

	// 4. Explicit close clears deadline, truncates maint-sets.nft, and resets sockets/conntrack.
	out, runErr = sb.run(t, maintPath, "", "close")
	require.NoError(t, runErr, "close failed: %s", out)
	assert.False(t, fileExists(filepath.Join(sb.root, "run/berth/maint.deadline")))
	setsBytes, err = os.ReadFile(filepath.Join(sb.root, "run/berth/maint-sets.nft"))
	require.NoError(t, err)
	assert.Empty(t, setsBytes)
	callsLog, err := os.ReadFile(sb.logFile)
	require.NoError(t, err)
	assert.Contains(t, string(callsLog), "ss -t -a -K src 192.168.64.5 dport = :443")
	assert.Contains(t, string(callsLog), "conntrack -D -s 192.168.64.5 -p tcp --dport 443")
}

func TestExecutedGuestWGPeerReplaceAtomicityAndValidation(t *testing.T) {
	t.Parallel()
	spec := testClusterSpec(t)
	maintRaw, err := renderBerthMaintScript(spec)
	require.NoError(t, err)
	sb := newScriptSandbox(t)
	maintPath := sb.installScript(t, "berth-maint", maintRaw)

	guestPriv := testWGKey(t, 50)
	guestPub := testWGKey(t, 51)
	hostPub := testWGKey(t, 52)
	peerPub := testWGKey(t, 53)
	origWG := "[Interface]\nAddress = 10.99.0.1/24\nListenPort = 51820\nPrivateKey = " + guestPriv + "\n\n[Peer]\nPublicKey = " + hostPub + "\nAllowedIPs = 10.99.0.254/32\n"
	wgConfPath := filepath.Join(sb.root, "etc/wireguard/wg0.conf")
	require.NoError(t, os.WriteFile(wgConfPath, []byte(origWG), 0o600))

	sb.writeStub(t, "wg-quick", "#!/bin/sh\nif [ \"$1\" = \"strip\" ]; then cat \"$2\"; exit 0; fi\nexit 1\n")

	// 1. Invalid octet 999.9.9.9/32 rejected before touching wg0.conf.
	out, runErr := sb.run(t, maintPath, hostPub+" 10.99.0.254/32\n"+peerPub+" 999.9.9.9/32\n", "wg-peer-replace")
	require.Error(t, runErr)
	assert.Contains(t, out, "valid IPv4 /32")

	// 2. Failed wg syncconf preserves original wg0.conf AND leaves 0 stripped temp dirs/files!
	sb.writeStub(t, "wg", "#!/bin/sh\nif [ \"$1\" = \"syncconf\" ]; then exit 1; fi\nexit 0\n")
	_, runErr = sb.run(t, maintPath, hostPub+" 10.99.0.254/32\n"+peerPub+" 10.99.0.10/32\n", "wg-peer-replace")
	require.Error(t, runErr)
	//nolint:gosec // Reading temp test file inside t.TempDir().
	afterFail, err := os.ReadFile(wgConfPath)
	require.NoError(t, err)
	assert.Equal(t, origWG, string(afterFail), "failed syncconf must not overwrite wg0.conf")
	runEntries, err := os.ReadDir(filepath.Join(sb.root, "run/berth"))
	require.NoError(t, err)
	assert.Empty(t, runEntries, "EXIT trap must clean up temp stripped WG directory")

	// 3. Successful syncconf + dump read-back atomically updates wg0.conf and masks private key.
	wgStub := "#!/usr/bin/env bash\n" +
		"if [ \"$1\" = \"syncconf\" ]; then exit 0; fi\n" +
		"if [ \"$1\" = \"show\" ] && [ \"$3\" = \"dump\" ]; then\n" +
		"  printf '%s\\t%s\\t51820\\toff\\n%s\\t(none)\\t(none)\\t10.99.0.254/32\\t0\\t0\\t0\\t25\\n%s\\t(none)\\t(none)\\t10.99.0.10/32\\t0\\t0\\t0\\t25\\n' " +
		guestPriv + " " + guestPub + " " + hostPub + " " + peerPub + "\n" +
		"  exit 0\nfi\nexit 1\n"
	sb.writeStub(t, "wg", wgStub)

	out, runErr = sb.run(t, maintPath, hostPub+" 10.99.0.254/32\n"+peerPub+" 10.99.0.10/32\n", "wg-peer-replace")
	require.NoError(t, runErr, "wg-peer-replace failed: %s", out)
	assert.NotContains(t, out, guestPriv)
	assert.True(t, strings.HasPrefix(out, "(hidden)\t"+guestPub))
	//nolint:gosec // Reading temp test file inside t.TempDir().
	updatedWG, err := os.ReadFile(wgConfPath)
	require.NoError(t, err)
	assert.Contains(t, string(updatedWG), peerPub)
	runEntries, err = os.ReadDir(filepath.Join(sb.root, "run/berth"))
	require.NoError(t, err)
	assert.Empty(t, runEntries)
}

func TestExecutedGuestNetSyncAndImageImport(t *testing.T) {
	t.Parallel()

	t.Run("berth-net-sync applies lease and no-ops on identical T1 renewal", func(t *testing.T) {
		t.Parallel()
		sb := newScriptSandbox(t)
		syncPath := sb.installScript(t, "berth-net-sync", renderNetSyncScript())
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "sys/class/net/eth0/ifindex"), []byte("2\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/systemd/netif/leases/2"),
			[]byte("ADDRESS=192.168.64.5\nROUTER=192.168.64.1\nNETMASK=255.255.255.0\n"), 0o600))

		out, runErr := sb.run(t, syncPath, "", "--boot")
		require.NoError(t, runErr, "berth-net-sync failed: %s", out)
		resolv, err := os.ReadFile(filepath.Join(sb.root, "etc/resolv.conf"))
		require.NoError(t, err)
		assert.Contains(t, string(resolv), "nameserver 192.168.64.1\n")
		leaseSets, err := os.ReadFile(filepath.Join(sb.root, "run/berth/lease-sets.nft"))
		require.NoError(t, err)
		assert.Contains(t, string(leaseSets), "add element inet berth bridge100_cidr { 192.168.64.0/24 }")

		// Truncate log and rerun identical lease -> must be a clean no-op with 0 nft calls.
		require.NoError(t, os.WriteFile(sb.logFile, nil, 0o600))
		out, runErr = sb.run(t, syncPath, "")
		require.NoError(t, runErr, "idempotent berth-net-sync failed: %s", out)
		callsLog, err := os.ReadFile(sb.logFile)
		require.NoError(t, err)
		assert.Empty(t, string(callsLog))
	})

	t.Run("berth-image-import rejects leading-hyphen flag injection and retag refreshes pin history", func(t *testing.T) {
		t.Parallel()
		sb := newScriptSandbox(t)
		imgPath := sb.installScript(t, "berth-image-import", renderImageImportScript())
		dA := "sha256:" + strings.Repeat("a", 64)
		dB := "sha256:" + strings.Repeat("b", 64)
		dC := "sha256:" + strings.Repeat("c", 64)

		k3sStub := "#!/usr/bin/env bash\n" +
			"printf 'k3s %s\\n' \"$*\" >> " + sb.logFile + "\n" +
			"if [ \"$1\" = \"crictl\" ]; then printf '{\"info\":{\"imageSpec\":{\"architecture\":\"arm64\"}}}\\n'; exit 0; fi\n" +
			"if [ \"$1\" = \"ctr\" ] && [ \"$5\" = \"ls\" ]; then\n" +
			"  printf 'REF TYPE DIGEST\\n'\n" +
			"  printf 'docker.io/org/app@%s application/vnd.oci.image.manifest.v1+json %s\\n' " + dB + " " + dB + "\n" +
			"  exit 0\nfi\nexit 0\n"
		sb.writeStub(t, "k3s", k3sStub)

		// Negative: leading-hyphen / malformed refs and traversal tarball paths MUST be rejected.
		for _, badArgs := range [][]string{
			{"import", "--plain-http.evil/app:v1"},
			{"import", "-flag/app:v1"},
			{"import", "a//b:v1"},
			{"import", "../escape.tar", "org/app:v1"},
			{"pre-pull", "--plain-http.evil/app@" + dA},
			{"retag", "--plain-http.evil/app:v1", "@" + dA},
		} {
			_, runErr := sb.run(t, imgPath, "", badArgs...)
			require.Error(t, runErr, "expected rejection for args %v", badArgs)
		}

		// Seed 3-digest pin history [dA, dB, dC], then retag back to dA -> dA becomes most recent
		// so reclaim MUST keep dC and dA pinned and only reclaim dB!
		keyOut, err := exec.CommandContext(context.Background(), "/bin/sh", "-c",
			"printf '%s' 'docker.io/org/app' | /usr/bin/shasum -a 256 | awk '{print $1}'").Output()
		require.NoError(t, err)
		pinFile := filepath.Join(sb.root, "var/lib/berth/image-pins", strings.TrimSpace(string(keyOut))+".list")
		require.NoError(t, os.WriteFile(pinFile, []byte(dA+"\n"+dB+"\n"+dC+"\n"), 0o600))

		out, runErr := sb.run(t, imgPath, "", "retag", "org/app:dev", "@"+dA)
		require.NoError(t, runErr, "retag failed: %s", out)

		out, runErr = sb.run(t, imgPath, "", "reclaim")
		require.NoError(t, runErr, "reclaim failed: %s", out)

		//nolint:gosec // Reading temp test file inside t.TempDir().
		remaining, err := os.ReadFile(pinFile)
		require.NoError(t, err)
		assert.Equal(t, dC+"\n"+dA+"\n", string(remaining), "retag must refresh pin history so restored digest survives reclaim")
		callsLog, err := os.ReadFile(sb.logFile)
		require.NoError(t, err)
		assert.Contains(t, string(callsLog), "rm -- docker.io/org/app@"+dB)
		assert.NotContains(t, string(callsLog), "rm -- docker.io/org/app@"+dA)
	})

	t.Run("berth-image-import arm64 positive import plus amd64 and empty-arch fail-closed cleanup", func(t *testing.T) {
		t.Parallel()
		dGood := "sha256:" + strings.Repeat("1", 64)
		dBad := "sha256:" + strings.Repeat("2", 64)

		// (a) Positive arm64 import via stdin AND via /-anchored tarball path.
		sbOK := newScriptSandbox(t)
		imgOK := sbOK.installScript(t, "berth-image-import", renderImageImportScript())
		sbOK.writeStub(t, "k3s", "#!/usr/bin/env bash\n"+
			"printf 'k3s %s\\n' \"$*\" >> "+sbOK.logFile+"\n"+
			"if [ \"$1\" = \"ctr\" ] && [ \"$5\" = \"import\" ]; then\n"+
			"  cat >/dev/null\n"+
			"  printf 'unpacking docker.io/org/app@%s (%s)...done\\n' "+dGood+" "+dGood+"\n"+
			"  exit 0\nfi\n"+
			"if [ \"$1\" = \"crictl\" ]; then printf '{\"info\":{\"imageSpec\":{\"architecture\":\"arm64\"}}}\\n'; exit 0; fi\n"+
			"exit 0\n")

		out, runErr := sbOK.run(t, imgOK, "tar-bytes", "import", "org/app:dev")
		require.NoError(t, runErr, "arm64 stdin import failed: %s", out)
		assert.Equal(t, "docker.io/org/app:dev "+dGood+"\n", out)

		tarFile := filepath.Join(sbOK.root, "image.tar")
		require.NoError(t, os.WriteFile(tarFile, []byte("tar-bytes"), 0o600))
		out, runErr = sbOK.run(t, imgOK, "", "import", tarFile, "org/app:dev")
		require.NoError(t, runErr, "arm64 file import failed: %s", out)
		assert.Equal(t, "docker.io/org/app:dev "+dGood+"\n", out)

		// (b) amd64 and (c) empty-architecture imports MUST fail closed, unlabel, and rm rejected refs without recording pins.
		for _, tc := range []struct {
			name    string
			inspect string
		}{
			{name: "amd64 rejected", inspect: `{"info":{"imageSpec":{"architecture":"amd64"}}}`},
			{name: "empty architecture rejected", inspect: `{"info":{"imageSpec":{}}}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				sbBad := newScriptSandbox(t)
				imgBad := sbBad.installScript(t, "berth-image-import", renderImageImportScript())
				sbBad.writeStub(t, "k3s", "#!/usr/bin/env bash\n"+
					"printf 'k3s %s\\n' \"$*\" >> "+sbBad.logFile+"\n"+
					"if [ \"$1\" = \"ctr\" ] && [ \"$5\" = \"import\" ]; then\n"+
					"  cat >/dev/null\n"+
					"  printf 'unpacking docker.io/org/app@%s (%s)...done\\n' "+dBad+" "+dBad+"\n"+
					"  exit 0\nfi\n"+
					"if [ \"$1\" = \"crictl\" ]; then printf '%s\\n' '"+tc.inspect+"'; exit 0; fi\n"+
					"exit 0\n")

				out, runErr := sbBad.run(t, imgBad, "tar-bytes", "import", "org/app:dev")
				require.Error(t, runErr)
				assert.Contains(t, out, "unsupported architecture")

				callsLog, err := os.ReadFile(sbBad.logFile)
				require.NoError(t, err)
				assert.Contains(t, string(callsLog), "label -- docker.io/org/app:dev io.cri-containerd.pinned=")
				assert.Contains(t, string(callsLog), "rm -- docker.io/org/app:dev")
				assert.Contains(t, string(callsLog), "rm -- docker.io/org/app@"+dBad)
				pinEntries, err := os.ReadDir(filepath.Join(sbBad.root, "var/lib/berth/image-pins"))
				require.NoError(t, err)
				assert.Empty(t, pinEntries, "rejected image must not be recorded in pin history")
			})
		}
	})
}
