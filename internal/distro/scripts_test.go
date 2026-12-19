package distro

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"berth.io/berth/internal/config"
)

func TestRenderDistroGuestFiles(t *testing.T) {
	t.Parallel()

	goodSHA := strings.Repeat("a", 64)

	t.Run("renders all 6 expected guest artifacts with strict permissions", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)
		artifacts, err := RenderDistroGuestFiles(spec, goodSHA)
		require.NoError(t, err)
		require.Len(t, artifacts, 6)

		wantPaths := []string{
			K3sConfigPath,
			AuditPolicyPath,
			K3sBinarySHA256Path,
			AuditDropInPath,
			BootstrapScriptPath,
			KubeconfigScriptPath,
		}
		wantModes := []os.FileMode{0o600, 0o600, 0o600, 0o644, 0o755, 0o755}
		for i := range wantPaths {
			assert.Equal(t, wantPaths[i], artifacts[i].Path)
			assert.Equal(t, wantModes[i], artifacts[i].Mode)
			assert.NotEmpty(t, artifacts[i].Content)
		}
		assert.Equal(t, goodSHA+"\n", artifacts[2].Content)
	})

	t.Run("rejects invalid inputs", func(t *testing.T) {
		t.Parallel()
		badSpec := config.DefaultSpec()
		badSpec.Metadata.Name = "BAD_NAME"

		tests := []struct {
			name string
			spec *config.ClusterSpec
			sha  string
		}{
			{name: "nil spec", spec: nil, sha: goodSHA},
			{name: "invalid spec", spec: &badSpec, sha: goodSHA},
			{name: "empty sha", spec: testClusterSpec(t), sha: ""},
			{name: "short sha", spec: testClusterSpec(t), sha: "abcd"},
			{name: "uppercase sha", spec: testClusterSpec(t), sha: strings.Repeat("A", 64)},
			{name: "non-hex sha", spec: testClusterSpec(t), sha: strings.Repeat("g", 64)},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := RenderDistroGuestFiles(tc.spec, tc.sha)
				require.Error(t, err)
			})
		}

		_, err := RenderBootstrapK3sScript(nil)
		require.Error(t, err)
		_, err = RenderBootstrapK3sScript(&badSpec)
		require.Error(t, err)
		_, err = RenderKubeconfigScript(nil)
		require.Error(t, err)
		_, err = RenderKubeconfigScript(&badSpec)
		require.Error(t, err)
	})
}

func TestGuestScriptsShellcheck(t *testing.T) {
	t.Parallel()

	shellcheckBin := "shellcheck"
	if _, err := exec.LookPath(shellcheckBin); err != nil {
		if _, statErr := os.Stat("/opt/homebrew/bin/shellcheck"); statErr == nil {
			shellcheckBin = "/opt/homebrew/bin/shellcheck"
		} else {
			t.Fatalf("shellcheck is required for guest script verification: %v", err)
		}
	}

	spec := testClusterSpec(t)
	bootstrapRaw, err := RenderBootstrapK3sScript(spec)
	require.NoError(t, err)
	kubeconfigRaw, err := RenderKubeconfigScript(spec)
	require.NoError(t, err)

	dir := t.TempDir()
	scripts := map[string]string{
		"berth-bootstrap-k3s": bootstrapRaw,
		"berth-kubeconfig":    kubeconfigRaw,
	}
	for name, content := range scripts {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(dir, name)
			require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
			//nolint:gosec // Runs shellcheck against generated guest script inside t.TempDir().
			cmd := exec.CommandContext(context.Background(), shellcheckBin, "-S", "warning", p)
			out, runErr := cmd.CombinedOutput()
			require.NoError(t, runErr, "shellcheck failed for %s:\n%s", name, string(out))
		})
	}
}

type distroScriptSandbox struct {
	root    string
	binDir  string
	logFile string
}

func newDistroScriptSandbox(t *testing.T) *distroScriptSandbox {
	t.Helper()
	root := t.TempDir()
	for _, sub := range []string{
		"bin",
		"run/berth",
		"etc/rancher/k3s",
		"etc/systemd/system",
		"usr/local/bin",
		"var/lib/rancher/k3s/server/tls",
		"var/log/kubernetes",
	} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, sub), 0o750))
	}
	sb := &distroScriptSandbox{
		root:    root,
		binDir:  filepath.Join(root, "bin"),
		logFile: filepath.Join(root, "calls.log"),
	}
	sb.writeStub(t, "sha256sum", "#!/bin/sh\nexec /usr/bin/shasum -a 256 \"$@\"\n")
	// Strip -o/-g ownership flags and setgid bit on macOS non-root temp dirs while logging exact args.
	sb.writeStub(t, "install", `#!/usr/bin/env bash
set -euo pipefail
printf 'install %s\n' "$*" >> `+sb.logFile+`
mode="0755"
is_dir=0
args=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    -d) is_dir=1; shift ;;
    -m) mode="$2"; shift 2 ;;
    -o|-g) shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
if [ "${#mode}" -eq 4 ] && [ "${mode:0:1}" = "2" ]; then
  mode="0${mode:1}"
fi
if [ "${is_dir}" -eq 1 ]; then
  mkdir -p "${args[0]}"
  chmod "${mode}" "${args[0]}"
else
  cp "${args[0]}" "${args[1]}"
  chmod "${mode}" "${args[1]}"
fi
`)
	sb.writeStub(t, "getent", "#!/bin/sh\nexit 0\n")
	sb.writeStub(t, "groupadd", "#!/bin/sh\nexit 0\n")
	sb.writeStub(t, "chown", "#!/bin/sh\nexit 0\n")
	sb.writeStub(t, "systemctl", "#!/bin/sh\nprintf 'systemctl %s\\n' \"$*\" >> "+sb.logFile+"\nexit 0\n")
	return sb
}

func (s *distroScriptSandbox) writeStub(t *testing.T, name, body string) {
	t.Helper()
	//nolint:gosec // Executable test stub strictly inside t.TempDir().
	require.NoError(t, os.WriteFile(filepath.Join(s.binDir, name), []byte(body), 0o700))
}

func (s *distroScriptSandbox) installScript(t *testing.T, name, raw string) string {
	t.Helper()
	rewritten := strings.NewReplacer(
		"/run/berth", filepath.Join(s.root, "run/berth"),
		"/etc/rancher/k3s", filepath.Join(s.root, "etc/rancher/k3s"),
		"/usr/local/bin/k3s", filepath.Join(s.root, "usr/local/bin/k3s"),
		"/etc/systemd/system/k3s.service", filepath.Join(s.root, "etc/systemd/system/k3s.service"),
		"/var/lib/rancher/k3s/server/tls", filepath.Join(s.root, "var/lib/rancher/k3s/server/tls"),
		"/var/log/kubernetes", filepath.Join(s.root, "var/log/kubernetes"),
	).Replace(raw)
	dst := filepath.Join(s.root, name)
	//nolint:gosec // Generated guest script tested inside isolated t.TempDir().
	require.NoError(t, os.WriteFile(dst, []byte(rewritten), 0o700))
	return dst
}

func (s *distroScriptSandbox) run(t *testing.T, scriptPath string, stdin []byte, extraPATH string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	bashBin := "/bin/bash"
	if _, statErr := os.Stat("/opt/homebrew/bin/bash"); statErr == nil {
		bashBin = "/opt/homebrew/bin/bash"
	}
	cmdArgs := append([]string{scriptPath}, args...)
	//nolint:gosec // Executes generated guest script inside isolated t.TempDir().
	cmd := exec.CommandContext(context.Background(), bashBin, cmdArgs...)
	pathEnv := s.binDir + ":/usr/bin:/bin"
	if extraPATH != "" {
		pathEnv = extraPATH + ":" + pathEnv
	}
	cmd.Env = []string{"PATH=" + pathEnv}
	if stdin != nil {
		cmd.Stdin = strings.NewReader(string(stdin))
	}
	var outBuf, errBuf strings.Builder
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func TestExecutedBootstrapK3sScript(t *testing.T) {
	t.Parallel()

	pki := newTestPKI(t)
	spec := testClusterSpec(t)
	scriptRaw, err := RenderBootstrapK3sScript(spec)
	require.NoError(t, err)

	fakeK3s := []byte("#!/usr/bin/env bash\n" +
		"if [ \"$1\" = \"kubectl\" ]; then\n" +
		"  if [ \"$4\" = \"get\" ]; then printf 'ok'; exit 0; fi\n" +
		"  if [ \"$4\" = \"apply\" ]; then cat > \"${0}.applied.yaml\"; exit 0; fi\n" +
		"fi\nexit 0\n")
	sum := sha256.Sum256(fakeK3s)
	goodSHA := hex.EncodeToString(sum[:])

	seedConfigs := func(t *testing.T, sb *distroScriptSandbox, sha string) {
		t.Helper()
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/rancher/k3s/k3s-arm64.sha256"), []byte(sha+"\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/rancher/k3s/config.yaml"), []byte("write-kubeconfig-mode: \"0600\"\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/rancher/k3s/audit-policy.yaml"), []byte("apiVersion: audit.k8s.io/v1\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/rancher/k3s/psa-config.yaml"), []byte("apiVersion: apiserver.config.k8s.io/v1\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "etc/rancher/k3s/k3s.yaml"), []byte("apiVersion: v1\nkind: Config\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "var/lib/rancher/k3s/server/tls/server-ca.crt"), pki.serverCAPEM, 0o600))
	}

	t.Run("rejects any command-line argument", func(t *testing.T) {
		t.Parallel()
		sb := newDistroScriptSandbox(t)
		seedConfigs(t, sb, goodSHA)
		scriptPath := sb.installScript(t, "berth-bootstrap-k3s", scriptRaw)

		stdout, stderr, runErr := sb.run(t, scriptPath, fakeK3s, "", "--unexpected")
		require.Error(t, runErr)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "accepts no arguments")
		_, statErr := os.Stat(filepath.Join(sb.root, "usr/local/bin/k3s"))
		assert.ErrorIs(t, statErr, os.ErrNotExist)
	})

	t.Run("fails closed on SHA-256 mismatch before installing binary", func(t *testing.T) {
		t.Parallel()
		sb := newDistroScriptSandbox(t)
		seedConfigs(t, sb, goodSHA)
		scriptPath := sb.installScript(t, "berth-bootstrap-k3s", scriptRaw)

		stdout, stderr, runErr := sb.run(t, scriptPath, []byte("tampered-binary"), "")
		require.Error(t, runErr)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "SHA-256 mismatch")
		_, statErr := os.Stat(filepath.Join(sb.root, "usr/local/bin/k3s"))
		assert.ErrorIs(t, statErr, os.ErrNotExist)
	})

	t.Run("verifies SHA-256 on stdin, installs k3s, applies CRB, and prints only server-ca.crt", func(t *testing.T) {
		t.Parallel()
		sb := newDistroScriptSandbox(t)
		seedConfigs(t, sb, goodSHA)
		scriptPath := sb.installScript(t, "berth-bootstrap-k3s", scriptRaw)

		stdout, stderr, runErr := sb.run(t, scriptPath, fakeK3s, "")
		require.NoError(t, runErr, "stderr: %s", stderr)

		// Stdout must contain strictly the server-ca.crt PEM and nothing else.
		assert.Equal(t, string(pki.serverCAPEM), stdout)
		caCert, err := ValidateServerCAPEM([]byte(stdout))
		require.NoError(t, err)
		assert.True(t, caCert.IsCA)

		// Installed binary, systemd unit, and ClusterRoleBinding manifest must exist.
		assert.Contains(t, scriptRaw, "ExecStart=/usr/local/bin/k3s server --config /etc/rancher/k3s/config.yaml")
		unitBytes, err := os.ReadFile(filepath.Join(sb.root, "etc/systemd/system/k3s.service"))
		require.NoError(t, err)
		assert.Contains(t, string(unitBytes), "ExecStart="+filepath.Join(sb.root, "usr/local/bin/k3s")+" server --config "+filepath.Join(sb.root, "etc/rancher/k3s/config.yaml"))

		appliedCRB, err := os.ReadFile(filepath.Join(sb.root, "usr/local/bin/k3s.applied.yaml"))
		require.NoError(t, err)
		assert.Contains(t, string(appliedCRB), "name: berth-operator-admin")
		assert.Contains(t, string(appliedCRB), "name: berth-operator")
		assert.Contains(t, string(appliedCRB), "name: cluster-admin")

		calls, err := os.ReadFile(sb.logFile)
		require.NoError(t, err)
		assert.Contains(t, string(calls), "install -d -m 2750 -o root -g berth-audit")
		assert.Contains(t, string(calls), "systemctl daemon-reload")
		assert.Contains(t, string(calls), "systemctl enable k3s.service")
		assert.Contains(t, string(calls), "systemctl restart k3s.service")

		// EXIT trap must remove temp bootstrap directory.
		runEntries, err := os.ReadDir(filepath.Join(sb.root, "run/berth"))
		require.NoError(t, err)
		assert.Empty(t, runEntries)
	})

	t.Run("accepts staged binary in /run/berth/k3s-stage when stdin is empty", func(t *testing.T) {
		t.Parallel()
		sb := newDistroScriptSandbox(t)
		seedConfigs(t, sb, goodSHA)
		require.NoError(t, os.WriteFile(filepath.Join(sb.root, "run/berth/k3s-stage"), fakeK3s, 0o600))
		scriptPath := sb.installScript(t, "berth-bootstrap-k3s", scriptRaw)

		stdout, stderr, runErr := sb.run(t, scriptPath, nil, "")
		require.NoError(t, runErr, "stderr: %s", stderr)
		assert.Equal(t, string(pki.serverCAPEM), stdout)
	})

	t.Run("fails closed when required psa-config.yaml is missing", func(t *testing.T) {
		t.Parallel()
		sb := newDistroScriptSandbox(t)
		seedConfigs(t, sb, goodSHA)
		require.NoError(t, os.Remove(filepath.Join(sb.root, "etc/rancher/k3s/psa-config.yaml")))
		scriptPath := sb.installScript(t, "berth-bootstrap-k3s", scriptRaw)

		_, stderr, runErr := sb.run(t, scriptPath, fakeK3s, "")
		require.Error(t, runErr)
		assert.Contains(t, stderr, "required regular file missing")
	})
}

func TestExecutedKubeconfigScript(t *testing.T) {
	t.Parallel()

	pki := newTestPKI(t)
	spec := testClusterSpec(t)
	scriptRaw, err := RenderKubeconfigScript(spec)
	require.NoError(t, err)

	seedTLS := func(t *testing.T, sb *distroScriptSandbox) {
		t.Helper()
		tlsDir := filepath.Join(sb.root, "var/lib/rancher/k3s/server/tls")
		require.NoError(t, os.WriteFile(filepath.Join(tlsDir, "client-ca.crt"), pki.clientCAPEM, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(tlsDir, "client-ca.key"), pki.clientCAKeyPEM, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(tlsDir, "server-ca.crt"), pki.serverCAPEM, 0o600))
	}

	t.Run("rejects extra arguments", func(t *testing.T) {
		t.Parallel()
		sb := newDistroScriptSandbox(t)
		seedTLS(t, sb)
		scriptPath := sb.installScript(t, "berth-kubeconfig", scriptRaw)

		stdout, stderr, runErr := sb.run(t, scriptPath, nil, "", "extra-arg")
		require.Error(t, runErr)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "accepts no arguments")
	})

	t.Run("fails closed when client-ca.key is missing", func(t *testing.T) {
		t.Parallel()
		sb := newDistroScriptSandbox(t)
		seedTLS(t, sb)
		require.NoError(t, os.Remove(filepath.Join(sb.root, "var/lib/rancher/k3s/server/tls/client-ca.key")))
		scriptPath := sb.installScript(t, "berth-kubeconfig", scriptRaw)

		_, stderr, runErr := sb.run(t, scriptPath, nil, "")
		require.Error(t, runErr)
		assert.Contains(t, stderr, "required TLS file missing")
	})

	t.Run("mints <=8h ECDSA P-256 client cert with real /usr/bin/openssl and cleans temp dir", func(t *testing.T) {
		t.Parallel()
		sb := newDistroScriptSandbox(t)
		seedTLS(t, sb)
		scriptPath := sb.installScript(t, "berth-kubeconfig", scriptRaw)

		assert.Contains(t, scriptRaw, "[req]")
		assert.Contains(t, scriptRaw, `openssl req -new -config "${tmp_dir}/openssl.cnf"`)
		assert.Contains(t, scriptRaw, `now_epoch="$(date -u +%s)"`)

		// Force /usr/bin/openssl explicitly in PATH ahead of anything else.
		stdout, stderr, runErr := sb.run(t, scriptPath, nil, "/usr/bin")
		require.NoError(t, runErr, "berth-kubeconfig failed: %s", stderr)
		assert.LessOrEqual(t, len(stdout), DefaultMaxKubeconfigBytes)
		assert.Contains(t, stdout, "server: https://10.99.0.1:6443")

		now := time.Now()
		_, leaf, err := ParseKubeconfigClientCreds([]byte(stdout), now)
		require.NoError(t, err)
		assert.Equal(t, OperatorCommonName, leaf.Subject.CommonName)
		assert.Equal(t, []string{OperatorGroup}, leaf.Subject.Organization)
		assert.False(t, leaf.IsCA)
		require.NoError(t, leaf.CheckSignatureFrom(pki.clientCACert))
		assert.True(t, leaf.NotAfter.After(now.Add(7*time.Hour)), "expected ~8h lifetime, got %s", leaf.NotAfter)
		assert.False(t, leaf.NotAfter.After(now.Add(MaxOperatorCertTTL+OperatorCertTTLSkew)))
		assert.Equal(t, MaxOperatorCertTTL, leaf.NotAfter.Sub(leaf.NotBefore), "total cert span must be strictly 8h with single date capture")

		// Verify EXIT trap left zero temp files behind.
		runEntries, err := os.ReadDir(filepath.Join(sb.root, "run/berth"))
		require.NoError(t, err)
		assert.Empty(t, runEntries)
	})
}
