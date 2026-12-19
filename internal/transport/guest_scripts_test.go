package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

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
		"etc/rancher/k3s",
		"var/lib/berth/image-pins",
		"var/lib/rancher/k3s/server/tls",
		"var/lib/rancher/k3s/server/db",
		"var/log/kubernetes",
		"var/lib/kubelet/pods",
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
		"/usr/local/bin/k3s", filepath.Join(s.binDir, "k3s"),
		"/run/berth-maint.lock", filepath.Join(s.root, "run/berth-maint.lock"),
		"/run/berth-image.lock", filepath.Join(s.root, "run/berth-image.lock"),
		"/run/berth", filepath.Join(s.root, "run/berth"),
		"/run/systemd/system", filepath.Join(s.root, "run/systemd/system"),
		"/run/systemd/netif/leases", filepath.Join(s.root, "run/systemd/netif/leases"),
		"/etc/nftables.conf", filepath.Join(s.root, "etc/nftables.conf"),
		"/etc/wireguard", filepath.Join(s.root, "etc/wireguard"),
		"/etc/rancher/k3s", filepath.Join(s.root, "etc/rancher/k3s"),
		"/etc/.resolv.conf.berth-XXXXXX", filepath.Join(s.root, "etc/.resolv.conf.berth-XXXXXX"),
		"/etc/resolv.conf", filepath.Join(s.root, "etc/resolv.conf"),
		"/var/lib/berth/image-pins", filepath.Join(s.root, "var/lib/berth/image-pins"),
		"/var/lib/rancher/k3s/server/tls", filepath.Join(s.root, "var/lib/rancher/k3s/server/tls"),
		"/var/lib/rancher/k3s/server/db/state.db", filepath.Join(s.root, "var/lib/rancher/k3s/server/db/state.db"),
		"/var/log/kubernetes/audit.log", filepath.Join(s.root, "var/log/kubernetes/audit.log"),
		"/var/log/kubernetes", filepath.Join(s.root, "var/log/kubernetes"),
		"/var/lib/kubelet/pods", filepath.Join(s.root, "var/lib/kubelet/pods"),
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

func (s *scriptSandbox) runBinBash(t *testing.T, pathEnv, scriptPath string, args ...string) (string, error) {
	t.Helper()
	if pathEnv == "" {
		pathEnv = s.binDir + ":/usr/bin:/bin"
	}
	cmdArgs := append([]string{scriptPath}, args...)
	//nolint:gosec // Executes generated guest script inside isolated t.TempDir() sandbox with /bin/bash.
	cmd := exec.CommandContext(context.Background(), "/bin/bash", cmdArgs...)
	cmd.Env = []string{"PATH=" + pathEnv}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (s *scriptSandbox) minimalToolPath(t *testing.T, exclude ...string) string {
	t.Helper()
	excluded := make(map[string]struct{}, len(exclude))
	for _, name := range exclude {
		excluded[name] = struct{}{}
	}
	toolDir := filepath.Join(t.TempDir(), "tools")
	require.NoError(t, os.MkdirAll(toolDir, 0o750))
	for _, tool := range []string{
		"awk", "cut", "dig", "dirname", "grep", "head", "id",
		"mktemp", "openssl", "python3", "sed", "tail", "tr", "wc",
	} {
		if _, skip := excluded[tool]; skip {
			continue
		}
		src := filepath.Join("/usr/bin", tool)
		if _, err := os.Stat(src); err != nil {
			resolved, lookErr := exec.LookPath(tool)
			if lookErr != nil {
				continue
			}
			src = resolved
		}
		require.NoError(t, os.Symlink(src, filepath.Join(toolDir, tool)))
	}
	return s.binDir + ":" + toolDir + ":/bin"
}

func writeTestCertPEM(t *testing.T, path string, notBefore, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: filepath.Base(path)},
		NotBefore:    notBefore.UTC(),
		NotAfter:     notAfter.UTC(),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	require.NoError(t, os.WriteFile(path, pemBytes, 0o600))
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

		// (a) Positive arm64 import via stdin; 2-arg tarball path MUST be rejected with exit 2.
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
		require.Error(t, runErr, "2-arg tarball path import must be rejected")
		var importExitErr *exec.ExitError
		require.ErrorAs(t, runErr, &importExitErr)
		assert.Equal(t, 2, importExitErr.ExitCode())
		assert.Contains(t, out, "usage: berth-image-import import <tag>")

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

func writeDNSProbeDigStub(t *testing.T, sb *scriptSandbox, apiHost string, svcOK, extNXDOMAIN bool, extStatus string) {
	t.Helper()
	svcResp := ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1001\nkubernetes.default.svc.cluster.local. 30 IN A 10.43.0.1\n"
	if !svcOK {
		svcResp = ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1001\n"
	}
	extResp := ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1003\n"
	if !extNXDOMAIN {
		if extStatus == "" {
			extResp = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1003\nprobe-nonce.unpermitted.berth-probe.invalid. 30 IN A 203.0.113.9\n"
		} else {
			extResp = ";; ->>HEADER<<- opcode: QUERY, status: " + extStatus + ", id: 1003\n"
		}
	}
	stub := "#!/bin/sh\n" +
		"printf 'dig %s\\n' \"$*\" >> " + sb.logFile + "\n" +
		"target=\"\"\n" +
		"for arg in \"$@\"; do\n" +
		"  case \"$arg\" in\n" +
		"    @10.43.0.10) ;;\n" +
		"    @*) printf 'unexpected dns server: %s\\n' \"$arg\" >&2; exit 1 ;;\n" +
		"    kubernetes.default.svc.cluster.local|" + apiHost + "|probe-*.unpermitted.berth-probe.invalid) target=\"$arg\" ;;\n" +
		"  esac\n" +
		"done\n" +
		"case \"$target\" in\n" +
		"  kubernetes.default.svc.cluster.local) printf '%b' '" + strings.ReplaceAll(svcResp, "\n", "\\n") + "' ;;\n" +
		"  " + apiHost + ") printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1002\\n" + apiHost + ". 30 IN A 10.99.0.1\\n' ;;\n" +
		"  probe-*.unpermitted.berth-probe.invalid) printf '%b' '" + strings.ReplaceAll(extResp, "\n", "\\n") + "' ;;\n" +
		"  *) printf 'unexpected query target\\n' >&2; exit 1 ;;\n" +
		"esac\n"
	sb.writeStub(t, "dig", stub)
}

func writeDNSProbeK3sStub(t *testing.T, sb *scriptSandbox, cmVal, podsOut, execVal, podUID string, execFail bool) {
	t.Helper()
	kubeconfigPath := filepath.Join(sb.root, "etc/rancher/k3s/k3s.yaml")
	require.NoError(t, os.WriteFile(kubeconfigPath, []byte("apiVersion: v1\nkind: Config\n"), 0o600))
	execAction := "printf '%s\\n' '" + execVal + "'; exit 0"
	if execFail {
		execAction = "printf 'exec failed: cat not found\\n' >&2; exit 1"
	}
	stub := "#!/bin/sh\n" +
		"printf 'k3s %s\\n' \"$*\" >> " + sb.logFile + "\n" +
		"if [ \"$1\" = \"kubectl\" ] && [ \"$2\" = \"--kubeconfig\" ] && [ \"$3\" = \"" + kubeconfigPath + "\" ] && [ \"$4\" = \"-n\" ] && [ \"$5\" = \"kube-system\" ]; then\n" +
		"  case \"$6\" in\n" +
		"    get)\n" +
		"      case \"$7\" in\n" +
		"        configmap) printf '%s\\n' '" + cmVal + "'; exit 0 ;;\n" +
		"        pods) printf '%s' '" + podsOut + "'; exit 0 ;;\n" +
		"        pod) printf '%s' '" + podUID + "'; exit 0 ;;\n" +
		"      esac\n" +
		"      ;;\n" +
		"    exec)\n" +
		"      " + execAction + "\n" +
		"      ;;\n" +
		"  esac\n" +
		"fi\n" +
		"exit 1\n"
	sb.writeStub(t, "k3s", stub)
}

func TestExecutedGuestDNSProbe(t *testing.T) {
	t.Parallel()
	spec := testClusterSpec(t)
	apiHost := "api." + spec.PKI.PrivateDomain
	maintRaw, err := renderBerthMaintScript(spec)
	require.NoError(t, err)

	t.Run("passes with lease.state, pinned k3s binary, explicit kubeconfig, matching CoreDNS pod exec upstream.conf, and nonce NXDOMAIN", func(t *testing.T) {
		t.Parallel()
		sb := newScriptSandbox(t)
		maintPath := sb.installScript(t, "berth-maint", maintRaw)
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\noptions edns0\n"), 0o600))
		writeDNSProbeK3sStub(t, sb, "forward . 192.168.64.1:53", "coredns-abcde ", "forward . 192.168.64.1:53", "", false)
		writeDNSProbeDigStub(t, sb, apiHost, true, true, "")

		out, runErr := sb.runBinBash(t, "", maintPath, "dns-probe")
		require.NoError(t, runErr, "dns-probe failed: %s", out)
		assert.Contains(t, out, "dns-probe: ok gw=192.168.64.1 cluster_dns=10.43.0.10")

		// Run a second time to verify cache-busting nonces differ across runs.
		out2, runErr := sb.runBinBash(t, "", maintPath, "dns-probe")
		require.NoError(t, runErr, "second dns-probe failed: %s", out2)

		callsLog, err := os.ReadFile(sb.logFile)
		require.NoError(t, err)
		logStr := string(callsLog)
		wantKC := "--kubeconfig " + filepath.Join(sb.root, "etc/rancher/k3s/k3s.yaml")
		assert.Contains(t, logStr, "k3s kubectl "+wantKC+" -n kube-system get configmap berth-upstream-dns")
		assert.Contains(t, logStr, "deletionTimestamp")
		assert.Contains(t, logStr, "k3s kubectl "+wantKC+" -n kube-system exec coredns-abcde -- cat /etc/coredns/upstream/upstream.conf")
		assert.Contains(t, logStr, "@10.43.0.10 kubernetes.default.svc.cluster.local A")
		assert.Contains(t, logStr, "@10.43.0.10 "+apiHost+" A")

		nonceMatches := regexp.MustCompile(`probe-[0-9a-f]{12}\.unpermitted\.berth-probe\.invalid`).FindAllString(logStr, -1)
		require.Len(t, nonceMatches, 2, "expected two nonce NXDOMAIN queries in log:\n%s", logStr)
		assert.NotEqual(t, nonceMatches[0], nonceMatches[1], "consecutive dns-probe runs must use distinct cache-busting nonces")
	})

	t.Run("passes with active DHCP lease fallback and distroless kubelet mounted upstream.conf", func(t *testing.T) {
		t.Parallel()
		sb := newScriptSandbox(t)
		maintPath := sb.installScript(t, "berth-maint", maintRaw)
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "sys/class/net/eth0/ifindex"), []byte("2\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/systemd/netif/leases/2"),
			[]byte("ADDRESS=192.168.64.5\nROUTER=192.168.64.1\nNETMASK=255.255.255.0\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))

		podUID := "11111111-2222-3333-4444-555555555555"
		mountDir := filepath.Join(sb.root, "var/lib/kubelet/pods", podUID, "volumes/kubernetes.io~configmap/upstream-dns")
		require.NoError(t, os.MkdirAll(mountDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(mountDir, "upstream.conf"), []byte("forward . 192.168.64.1:53\n"), 0o600))
		writeDNSProbeK3sStub(t, sb, "forward . 192.168.64.1:53", "coredns-distroless ", "", podUID, true)
		writeDNSProbeDigStub(t, sb, apiHost, true, true, "")

		out, runErr := sb.runBinBash(t, "", maintPath, "dns-probe")
		require.NoError(t, runErr, "dns-probe kubelet fallback failed: %s", out)
		assert.Contains(t, out, "dns-probe: ok gw=192.168.64.1")
	})

	t.Run("fails closed on missing k3s, terminating pods, upstream.conf mismatches, and DNS policy violations", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name        string
			setup       func(t *testing.T, sb *scriptSandbox)
			args        []string
			wantErrPart string
		}{
			{
				name: "missing k3s binary fails closed without silently skipping CoreDNS verification",
				setup: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))
					writeDNSProbeDigStub(t, sb, apiHost, true, true, "")
				},
				args:        []string{"dns-probe"},
				wantErrPart: "k3s binary missing or invalid",
			},
			{
				name: "symlinked k3s binary fails closed",
				setup: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))
					realBin := filepath.Join(sb.root, "real-k3s")
					//nolint:gosec // Test executable strictly inside t.TempDir().
					require.NoError(t, os.WriteFile(realBin, []byte("#!/bin/sh\nexit 0\n"), 0o700))
					require.NoError(t, os.Symlink(realBin, filepath.Join(sb.binDir, "k3s")))
					writeDNSProbeDigStub(t, sb, apiHost, true, true, "")
				},
				args:        []string{"dns-probe"},
				wantErrPart: "k3s binary missing or invalid",
			},
			{
				name: "missing or symlinked admin kubeconfig fails closed",
				setup: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))
					writeDNSProbeK3sStub(t, sb, "forward . 192.168.64.1:53", "coredns-abcde", "forward . 192.168.64.1:53", "", false)
					require.NoError(t, os.Remove(filepath.Join(sb.root, "etc/rancher/k3s/k3s.yaml")))
					writeDNSProbeDigStub(t, sb, apiHost, true, true, "")
				},
				args:        []string{"dns-probe"},
				wantErrPart: "admin kubeconfig missing or symlink",
			},
			{
				name: "mismatched CoreDNS pod exec mounted upstream.conf",
				setup: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))
					writeDNSProbeK3sStub(t, sb, "forward . 192.168.64.1:53", "coredns-stale", "forward . 192.168.64.99:53", "", false)
					writeDNSProbeDigStub(t, sb, apiHost, true, true, "")
				},
				args:        []string{"dns-probe"},
				wantErrPart: "mounted upstream.conf mismatch",
			},
			{
				name: "mismatched ConfigMap berth-upstream-dns",
				setup: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))
					writeDNSProbeK3sStub(t, sb, "forward . 192.168.64.99:53", "coredns-abcde", "forward . 192.168.64.1:53", "", false)
					writeDNSProbeDigStub(t, sb, apiHost, true, true, "")
				},
				args:        []string{"dns-probe"},
				wantErrPart: "ConfigMap/berth-upstream-dns mismatch",
			},
			{
				name: "mismatched distroless kubelet mounted upstream.conf",
				setup: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))
					podUID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
					mountDir := filepath.Join(sb.root, "var/lib/kubelet/pods", podUID, "volumes/kubernetes.io~configmap/upstream-dns")
					require.NoError(t, os.MkdirAll(mountDir, 0o750))
					require.NoError(t, os.WriteFile(filepath.Join(mountDir, "upstream.conf"), []byte("forward . 192.168.64.77:53\n"), 0o600))
					writeDNSProbeK3sStub(t, sb, "forward . 192.168.64.1:53", "coredns-distroless", "", podUID, true)
					writeDNSProbeDigStub(t, sb, apiHost, true, true, "")
				},
				args:        []string{"dns-probe"},
				wantErrPart: "mounted upstream.conf mismatch",
			},
			{
				name: "no ready non-terminating CoreDNS pod",
				setup: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))
					writeDNSProbeK3sStub(t, sb, "forward . 192.168.64.1:53", "   ", "", "", false)
					writeDNSProbeDigStub(t, sb, apiHost, true, true, "")
				},
				args:        []string{"dns-probe"},
				wantErrPart: "no ready non-terminating CoreDNS pod",
			},
			{
				name: "unpermitted external domain resolves unexpectedly",
				setup: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))
					writeDNSProbeK3sStub(t, sb, "forward . 192.168.64.1:53", "coredns-abcde", "forward . 192.168.64.1:53", "", false)
					writeDNSProbeDigStub(t, sb, apiHost, true, false, "")
				},
				args:        []string{"dns-probe"},
				wantErrPart: "unexpectedly resolved",
			},
			{
				name: "unpermitted external domain returns SERVFAIL instead of NXDOMAIN",
				setup: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))
					writeDNSProbeK3sStub(t, sb, "forward . 192.168.64.1:53", "coredns-abcde", "forward . 192.168.64.1:53", "", false)
					writeDNSProbeDigStub(t, sb, apiHost, true, false, "SERVFAIL")
				},
				args:        []string{"dns-probe"},
				wantErrPart: "did not return NXDOMAIN",
			},
			{
				name: "internal kubernetes service fails resolution",
				setup: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))
					writeDNSProbeK3sStub(t, sb, "forward . 192.168.64.1:53", "coredns-abcde", "forward . 192.168.64.1:53", "", false)
					writeDNSProbeDigStub(t, sb, apiHost, false, true, "")
				},
				args:        []string{"dns-probe"},
				wantErrPart: "did not return NOERROR",
			},
			{
				name: "missing vmnet gateway lease fails closed",
				setup: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))
					writeDNSProbeDigStub(t, sb, apiHost, true, true, "")
				},
				args:        []string{"dns-probe"},
				wantErrPart: "expected vmnet gateway",
			},
			{
				name: "resolv.conf nameserver mismatch fails closed",
				setup: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.99\n"), 0o600))
					writeDNSProbeDigStub(t, sb, apiHost, true, true, "")
				},
				args:        []string{"dns-probe"},
				wantErrPart: "missing expected nameserver",
			},
			{
				name:        "extra arguments rejected",
				setup:       func(t *testing.T, _ *scriptSandbox) { t.Helper() },
				args:        []string{"dns-probe", "unexpected"},
				wantErrPart: "accepts no arguments",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				sb := newScriptSandbox(t)
				maintPath := sb.installScript(t, "berth-maint", maintRaw)
				tc.setup(t, sb)

				out, runErr := sb.runBinBash(t, "", maintPath, tc.args...)
				require.Error(t, runErr, "expected dns-probe failure for %s, got output: %s", tc.name, out)
				assert.Contains(t, out, tc.wantErrPart)
			})
		}
	})

	t.Run("falls back to python3 when dig is absent and fails closed without dig or python3", func(t *testing.T) {
		t.Parallel()

		t.Run("python3 fallback", func(t *testing.T) {
			t.Parallel()
			sb := newScriptSandbox(t)
			maintPath := sb.installScript(t, "berth-maint", maintRaw)
			require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))
			writeDNSProbeK3sStub(t, sb, "forward . 192.168.64.1:53", "coredns-abcde", "forward . 192.168.64.1:53", "", false)

			sb.writeStub(t, "python3", "#!/bin/sh\n"+
				"cat >/dev/null\n"+
				"printf 'python3 %s\\n' \"$*\" >> "+sb.logFile+"\n"+
				"if [ \"$2\" != \"10.43.0.10\" ]; then exit 1; fi\n"+
				"exit 0\n")

			pathNoDig := sb.minimalToolPath(t, "dig", "python3")
			out, runErr := sb.runBinBash(t, pathNoDig, maintPath, "dns-probe")
			require.NoError(t, runErr, "python3 fallback failed: %s", out)
			assert.Contains(t, out, "dns-probe: ok gw=192.168.64.1")

			callsLog, err := os.ReadFile(sb.logFile)
			require.NoError(t, err)
			assert.Contains(t, string(callsLog), "python3 - 10.43.0.10 kubernetes.default.svc.cluster.local ok")
			assert.Contains(t, string(callsLog), "python3 - 10.43.0.10 "+apiHost+" ok")
			assert.Regexp(t, `python3 - 10\.43\.0\.10 probe-[0-9a-f]{12}\.unpermitted\.berth-probe\.invalid nxdomain`, string(callsLog))

			// Negative: python3 signals unpermitted domain did not return NXDOMAIN.
			sb.writeStub(t, "python3", "#!/bin/sh\n"+
				"cat >/dev/null\n"+
				"if [ \"$4\" = \"nxdomain\" ]; then printf 'berth-maint: unpermitted domain expected NXDOMAIN\\n' >&2; exit 1; fi\n"+
				"exit 0\n")
			out, runErr = sb.runBinBash(t, pathNoDig, maintPath, "dns-probe")
			require.Error(t, runErr)
			assert.Contains(t, out, "expected NXDOMAIN")
		})

		t.Run("fails closed when neither dig nor python3 is installed even if getent exists", func(t *testing.T) {
			t.Parallel()
			sb := newScriptSandbox(t)
			maintPath := sb.installScript(t, "berth-maint", maintRaw)
			require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/lease.state"), []byte("192.168.64.5 192.168.64.1 192.168.64.0/24\n"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/resolv.conf"), []byte("nameserver 192.168.64.1\n"), 0o600))
			writeDNSProbeK3sStub(t, sb, "forward . 192.168.64.1:53", "coredns-abcde", "forward . 192.168.64.1:53", "", false)
			sb.writeStub(t, "getent", "#!/bin/sh\nprintf '10.43.0.1 STREAM %s\\n' \"$2\"\nexit 0\n")

			pathNoDigOrPy := sb.minimalToolPath(t, "dig", "python3")
			out, runErr := sb.runBinBash(t, pathNoDigOrPy, maintPath, "dns-probe")
			require.Error(t, runErr)
			assert.Contains(t, out, "requires dig or python3")
		})
	})
}

func TestExecutedGuestDiagCertExpiryAndBoundedAudit(t *testing.T) {
	t.Parallel()
	spec := testClusterSpec(t)
	maintRaw, err := renderBerthMaintScript(spec)
	require.NoError(t, err)

	t.Run("prints cert dates, days_remaining, and bounded metadata-only audit summary without leaking secrets", func(t *testing.T) {
		t.Parallel()
		sb := newScriptSandbox(t)
		maintPath := sb.installScript(t, "berth-maint", maintRaw)
		sb.writeStub(t, "bpftool", "#!/bin/sh\nprintf 'xdp: none\\n'\n")
		sb.writeStub(t, "wg", "#!/bin/sh\nprintf 'interface: wg0\\n  public key: pub\\n  private key: (hidden)\\n'\n")

		now := time.Now().UTC()
		tlsDir := filepath.Join(sb.root, "var/lib/rancher/k3s/server/tls")
		writeTestCertPEM(t, filepath.Join(tlsDir, "valid-30d.crt"), now.Add(-1*time.Hour), now.Add(30*24*time.Hour+2*time.Hour))
		writeTestCertPEM(t, filepath.Join(tlsDir, "valid-365d.crt"), now.Add(-1*time.Hour), now.Add(365*24*time.Hour+2*time.Hour))
		writeTestCertPEM(t, filepath.Join(tlsDir, "expired-5d.crt"), now.Add(-30*24*time.Hour), now.Add(-5*24*time.Hour-2*time.Hour))
		require.NoError(t, os.WriteFile(filepath.Join(tlsDir, "corrupt.crt"), []byte("not-a-valid-pem\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(tlsDir, "server-ca.key"),
			[]byte("-----BEGIN PRIVATE KEY-----\nSECRET_PRIVATE_KEY_MATERIAL_DO_NOT_DUMP\n-----END PRIVATE KEY-----\n"), 0o600))

		var auditBuf strings.Builder
		for i := 1; i <= 120; i++ {
			fmt.Fprintf(&auditBuf,
				`{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","verb":"get","stageTimestamp":"2026-12-18T21:00:%02dZ","user":{"username":"berth-operator"},"objectRef":{"resource":"secrets","namespace":"default","name":"secret-%d"},"responseStatus":{"code":200},"requestObject":{"data":{"token":"RAW_SECRET_VALUE_SHOULD_NOT_LEAK"}},"annotations":{"berth.io/raw":"ANNOT_SECRET_SHOULD_NOT_LEAK"}}`+"\n",
				i%60, i,
			)
		}
		auditBuf.WriteString("RAW_NON_JSON_SECRET=DO_NOT_LEAK_TOKEN_999\n")
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "var/log/kubernetes/audit.log"), []byte(auditBuf.String()), 0o600))

		out, runErr := sb.runBinBash(t, "", maintPath, "diag")
		require.NoError(t, runErr, "diag failed: %s", out)

		// nftables output must be bounded to table inet berth + cilium-nat chain, never full ruleset.
		assert.Contains(t, out, "=== nftables ===")
		assert.Contains(t, out, "=== cilium-nat ===")
		callsLog, err := os.ReadFile(sb.logFile)
		require.NoError(t, err)
		assert.Contains(t, string(callsLog), "nft -u list table inet berth")
		assert.Contains(t, string(callsLog), "nft list chain ip nat CILIUM_POST_nat")
		assert.NotContains(t, string(callsLog), "nft list ruleset")

		// Cert expiry section must include -dates and accurate days_remaining values.
		assert.Contains(t, out, "=== cert-expiry ===")
		assert.Contains(t, out, "notBefore=")
		assert.Contains(t, out, "notAfter=")
		assert.Contains(t, out, "valid-30d.crt:")
		assert.Contains(t, out, "days_remaining=30")
		assert.Contains(t, out, "valid-365d.crt:")
		assert.Contains(t, out, "days_remaining=365")
		assert.Contains(t, out, "expired-5d.crt:")
		assert.Contains(t, out, "days_remaining=-6")
		assert.Contains(t, out, "corrupt.crt: invalid-certificate days_remaining=unknown")
		assert.NotContains(t, out, "SECRET_PRIVATE_KEY_MATERIAL_DO_NOT_DUMP")

		// Bounded audit summary must never dump raw secret payloads or unbounded line counts.
		auditIdx := strings.Index(out, "=== audit-summary ===\n")
		require.Positive(t, auditIdx, "missing === audit-summary === section in:\n%s", out)
		auditSection := strings.TrimSpace(out[auditIdx+len("=== audit-summary ===\n"):])
		auditLines := strings.Split(auditSection, "\n")
		assert.LessOrEqual(t, len(auditLines), 21, "audit summary must be bounded to header + <=20 rows, got %d lines", len(auditLines))
		assert.Contains(t, auditLines[0], "total_lines=121")
		assert.Contains(t, auditLines[0], "sampled=50")
		assert.Contains(t, auditLines[0], "shown=20")
		assert.Contains(t, auditLines[0], "unparsed=1")
		assert.Contains(t, auditSection, "level=Metadata verb=get user=berth-operator resource=secrets namespace=default status=200")
		assert.NotContains(t, out, "RAW_SECRET_VALUE_SHOULD_NOT_LEAK")
		assert.NotContains(t, out, "ANNOT_SECRET_SHOULD_NOT_LEAK")
		assert.NotContains(t, out, "DO_NOT_LEAK_TOKEN_999")
	})

	t.Run("uses openssl checkend fallback when date parsing fails and numeric audit fallback without python3", func(t *testing.T) {
		t.Parallel()
		sb := newScriptSandbox(t)
		maintPath := sb.installScript(t, "berth-maint", maintRaw)
		sb.writeStub(t, "bpftool", "#!/bin/sh\nexit 0\n")
		sb.writeStub(t, "wg", "#!/bin/sh\nexit 0\n")
		// Stub date so +%s works but -d and -j fail, forcing openssl x509 -checkend fallback.
		sb.writeStub(t, "date", "#!/bin/sh\n"+
			"for a in \"$@\"; do\n"+
			"  if [ \"$a\" = \"-d\" ] || [ \"$a\" = \"-j\" ]; then exit 1; fi\n"+
			"done\n"+
			"exec /bin/date \"$@\"\n")

		now := time.Now().UTC()
		tlsDir := filepath.Join(sb.root, "var/lib/rancher/k3s/server/tls")
		writeTestCertPEM(t, filepath.Join(tlsDir, "checkend-15d.crt"), now.Add(-1*time.Hour), now.Add(15*24*time.Hour+2*time.Hour))
		writeTestCertPEM(t, filepath.Join(tlsDir, "checkend-expired.crt"), now.Add(-10*24*time.Hour), now.Add(-1*time.Hour))
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "var/log/kubernetes/audit.log"),
			[]byte("{\"level\":\"Metadata\",\"requestObject\":{\"data\":{\"k\":\"SECRET_NO_PY\"}}}\n"), 0o600))

		pathNoPy := sb.minimalToolPath(t, "python3")
		out, runErr := sb.runBinBash(t, pathNoPy, maintPath, "diag")
		require.NoError(t, runErr, "diag fallback failed: %s", out)

		assert.Contains(t, out, "checkend-15d.crt:")
		assert.Contains(t, out, "days_remaining=15")
		assert.Contains(t, out, "checkend-expired.crt:")
		assert.Contains(t, out, "days_remaining=-1")
		assert.Contains(t, out, "total_lines=1")
		assert.Contains(t, out, "total_bytes=")
		assert.NotContains(t, out, "SECRET_NO_PY")
	})

	t.Run("handles missing or symlinked audit log safely and rejects extra arguments", func(t *testing.T) {
		t.Parallel()
		sb := newScriptSandbox(t)
		maintPath := sb.installScript(t, "berth-maint", maintRaw)
		sb.writeStub(t, "bpftool", "#!/bin/sh\nexit 0\n")
		sb.writeStub(t, "wg", "#!/bin/sh\nexit 0\n")

		// Missing audit log -> audit_log=unavailable.
		out, runErr := sb.runBinBash(t, "", maintPath, "diag")
		require.NoError(t, runErr, "diag missing audit log failed: %s", out)
		assert.Contains(t, out, "audit_log=unavailable")

		// Symlinked audit log -> refused without reading target.
		secretTarget := filepath.Join(sb.root, "secret-target.txt")
		require.NoError(t, os.WriteFile(secretTarget, []byte("SYMLINK_SECRET_SHOULD_NOT_BE_READ\n"), 0o600))
		require.NoError(t, os.Symlink(secretTarget, filepath.Join(sb.root, "var/log/kubernetes/audit.log")))
		out, runErr = sb.runBinBash(t, "", maintPath, "diag")
		require.NoError(t, runErr, "diag symlink audit log failed: %s", out)
		assert.Contains(t, out, "audit_log=unavailable")
		assert.NotContains(t, out, "SYMLINK_SECRET_SHOULD_NOT_BE_READ")

		// Extra arguments -> rejected with exit 2.
		out, runErr = sb.runBinBash(t, "", maintPath, "diag", "extra")
		require.Error(t, runErr)
		assert.Contains(t, out, "accepts no arguments")
	})
}

func seedK3sConfigCheckFixture(t *testing.T, sb *scriptSandbox, stateDBBytes []byte, writeStateDB bool) {
	t.Helper()
	k3sDir := filepath.Join(sb.root, "etc/rancher/k3s")
	// Omit trailing newline on config.yaml intentionally to verify trailing-newline normalization.
	require.NoError(t, os.WriteFile(filepath.Join(k3sDir, "config.yaml"), []byte("bind-address: 10.99.0.1\nsecrets-encryption: true"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(k3sDir, "audit-policy.yaml"), []byte("apiVersion: audit.k8s.io/v1\nkind: Policy\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(k3sDir, "psa-config.yaml"), []byte("apiVersion: apiserver.config.k8s.io/v1\nkind: AdmissionConfiguration\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(sb.root, "var/log/kubernetes/audit.log"), []byte("{\"level\":\"Metadata\"}\n"), 0o600))
	if writeStateDB {
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "var/lib/rancher/k3s/server/db/state.db"), stateDBBytes, 0o600))
	}
}

func TestExecutedGuestK3sConfigCheck(t *testing.T) {
	t.Parallel()
	spec := testClusterSpec(t)
	maintRaw, err := renderBerthMaintScript(spec)
	require.NoError(t, err)

	t.Run("emits all bounded sections and detects secretbox header without dumping state.db bytes", func(t *testing.T) {
		t.Parallel()
		sb := newScriptSandbox(t)
		maintPath := sb.installScript(t, "berth-maint", maintRaw)
		dbBytes := []byte("SQLite format 3\x00\x01\x02k8s:enc:secretbox:v1:key1:RAW_CIPHERTEXT_NEVER_DUMP\x00")
		seedK3sConfigCheckFixture(t, sb, dbBytes, true)

		out, runErr := sb.runBinBash(t, "", maintPath, "k3s-config-check")
		require.NoError(t, runErr, "k3s-config-check failed: %s", out)

		for _, header := range []string{
			"=== k3s-config ===\n",
			"\n=== audit-policy ===\n",
			"\n=== psa-config ===\n",
			"\n=== audit-dir-stat ===\n",
			"\n=== audit-log-stat ===\n",
			"\n=== state-db-secretbox ===\n",
		} {
			assert.Contains(t, out, header)
		}
		assert.Contains(t, out, "bind-address: 10.99.0.1\nsecrets-encryption: true\n=== audit-policy ===\n")
		assert.Contains(t, out, "apiVersion: audit.k8s.io/v1")
		assert.Contains(t, out, "kind: AdmissionConfiguration")
		assert.Contains(t, out, "secretbox_header_present=yes\n")
		assert.NotContains(t, out, "RAW_CIPHERTEXT_NEVER_DUMP")
		assert.NotContains(t, out, "SQLite format 3")
	})

	t.Run("reports WAL-only secretbox header, absent header, and missing state.db cleanly", func(t *testing.T) {
		t.Parallel()

		t.Run("secretbox header only in state.db-wal", func(t *testing.T) {
			t.Parallel()
			sb := newScriptSandbox(t)
			maintPath := sb.installScript(t, "berth-maint", maintRaw)
			seedK3sConfigCheckFixture(t, sb, []byte("SQLite format 3\x00UNCHECKPOINTED_DB\x00"), true)
			walBytes := []byte("\x37\x7f\x06\x82\x00k8s:enc:secretbox:v1:key1:WAL_CIPHERTEXT_NEVER_DUMP\x00")
			require.NoError(t, os.WriteFile(filepath.Join(sb.root, "var/lib/rancher/k3s/server/db/state.db-wal"), walBytes, 0o600))

			out, runErr := sb.runBinBash(t, "", maintPath, "k3s-config-check")
			require.NoError(t, runErr, "k3s-config-check failed: %s", out)
			assert.Contains(t, out, "secretbox_header_present=yes\n")
			assert.NotContains(t, out, "WAL_CIPHERTEXT_NEVER_DUMP")
			assert.NotContains(t, out, "UNCHECKPOINTED_DB")
		})

		t.Run("secretbox header absent", func(t *testing.T) {
			t.Parallel()
			sb := newScriptSandbox(t)
			maintPath := sb.installScript(t, "berth-maint", maintRaw)
			seedK3sConfigCheckFixture(t, sb, []byte("SQLite format 3\x00PLAINTEXT_ROW_NEVER_DUMP\x00"), true)

			out, runErr := sb.runBinBash(t, "", maintPath, "k3s-config-check")
			require.NoError(t, runErr, "k3s-config-check failed: %s", out)
			assert.Contains(t, out, "secretbox_header_present=no\n")
			assert.NotContains(t, out, "PLAINTEXT_ROW_NEVER_DUMP")
		})

		t.Run("state.db missing", func(t *testing.T) {
			t.Parallel()
			sb := newScriptSandbox(t)
			maintPath := sb.installScript(t, "berth-maint", maintRaw)
			seedK3sConfigCheckFixture(t, sb, nil, false)

			out, runErr := sb.runBinBash(t, "", maintPath, "k3s-config-check")
			require.NoError(t, runErr, "k3s-config-check failed: %s", out)
			assert.Contains(t, out, "state_db=missing\n")
		})
	})

	t.Run("fails closed on symlinks, oversized config files, missing files, and extra args", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name        string
			mutate      func(t *testing.T, sb *scriptSandbox)
			args        []string
			wantExit    int
			wantErrPart string
		}{
			{
				name:        "extra argument rejected with exit 2",
				mutate:      func(t *testing.T, _ *scriptSandbox) { t.Helper() },
				args:        []string{"k3s-config-check", "extra"},
				wantExit:    2,
				wantErrPart: "accepts no arguments",
			},
			{
				name: "oversized config file rejected",
				mutate: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					big := strings.Repeat("a", 16385)
					require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/rancher/k3s/config.yaml"), []byte(big), 0o600))
				},
				args:        []string{"k3s-config-check"},
				wantExit:    1,
				wantErrPart: "exceeds 16384-byte limit",
			},
			{
				name: "symlinked audit-policy rejected",
				mutate: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					target := filepath.Join(sb.root, "secret.txt")
					require.NoError(t, os.WriteFile(target, []byte("SYMLINK_SECRET\n"), 0o600))
					policyPath := filepath.Join(sb.root, "etc/rancher/k3s/audit-policy.yaml")
					require.NoError(t, os.Remove(policyPath))
					require.NoError(t, os.Symlink(target, policyPath))
				},
				args:        []string{"k3s-config-check"},
				wantExit:    1,
				wantErrPart: "missing or symlink",
			},
			{
				name: "symlinked audit.log rejected",
				mutate: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					target := filepath.Join(sb.root, "other-log.txt")
					require.NoError(t, os.WriteFile(target, []byte("other\n"), 0o600))
					logPath := filepath.Join(sb.root, "var/log/kubernetes/audit.log")
					require.NoError(t, os.Remove(logPath))
					require.NoError(t, os.Symlink(target, logPath))
				},
				args:        []string{"k3s-config-check"},
				wantExit:    1,
				wantErrPart: "audit log missing or symlink",
			},
			{
				name: "symlinked state.db rejected",
				mutate: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					target := filepath.Join(sb.root, "other.db")
					require.NoError(t, os.WriteFile(target, []byte("k8s:enc:secretbox:v1:\n"), 0o600))
					dbPath := filepath.Join(sb.root, "var/lib/rancher/k3s/server/db/state.db")
					require.NoError(t, os.Remove(dbPath))
					require.NoError(t, os.Symlink(target, dbPath))
				},
				args:        []string{"k3s-config-check"},
				wantExit:    1,
				wantErrPart: "state db or wal must not be a symlink",
			},
			{
				name: "symlinked state.db-wal rejected",
				mutate: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					target := filepath.Join(sb.root, "other.db-wal")
					require.NoError(t, os.WriteFile(target, []byte("k8s:enc:secretbox:v1:\n"), 0o600))
					walPath := filepath.Join(sb.root, "var/lib/rancher/k3s/server/db/state.db-wal")
					require.NoError(t, os.Symlink(target, walPath))
				},
				args:        []string{"k3s-config-check"},
				wantExit:    1,
				wantErrPart: "state db or wal must not be a symlink",
			},
			{
				name: "missing psa-config rejected",
				mutate: func(t *testing.T, sb *scriptSandbox) {
					t.Helper()
					require.NoError(t, os.Remove(filepath.Join(sb.root, "etc/rancher/k3s/psa-config.yaml")))
				},
				args:        []string{"k3s-config-check"},
				wantExit:    1,
				wantErrPart: "missing or symlink",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				sb := newScriptSandbox(t)
				maintPath := sb.installScript(t, "berth-maint", maintRaw)
				seedK3sConfigCheckFixture(t, sb, []byte("k8s:enc:secretbox:v1:"), true)
				tc.mutate(t, sb)

				out, runErr := sb.runBinBash(t, "", maintPath, tc.args...)
				require.Error(t, runErr, "expected k3s-config-check failure for %s, got output: %s", tc.name, out)
				var exitErr *exec.ExitError
				require.ErrorAs(t, runErr, &exitErr)
				assert.Equal(t, tc.wantExit, exitErr.ExitCode())
				assert.Contains(t, out, tc.wantErrPart)
				assert.NotContains(t, out, "SYMLINK_SECRET")
			})
		}
	})
}
