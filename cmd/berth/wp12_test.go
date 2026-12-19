package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"berth.io/berth/internal/cni"
	"berth.io/berth/internal/config"
	"berth.io/berth/internal/distro"
	"berth.io/berth/internal/pki"
	"berth.io/berth/internal/security"
	"berth.io/berth/internal/transport"
	"berth.io/berth/internal/verify"
	"berth.io/berth/internal/vm"
)

func writeTestExecutable(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, data, 0o600))
	require.NoError(t, os.Chmod(path, mode))
}

func TestCLIPKIWorkflow(t *testing.T) {
	fixedNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	t.Run("init, issue, inspect text+json, and verify end-to-end", func(t *testing.T) {
		h := newCLIHarness(t)
		h.deps.now = func() time.Time { return fixedNow }

		pkiDir := filepath.Join(t.TempDir(), "pki")

		var out, errBuf bytes.Buffer
		code := run(context.Background(), []string{
			"pki", "init", "--spec", h.specPath, "--out-dir", pkiDir,
		}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		assert.Contains(t, out.String(), "Initialized Edge Root CA")
		assert.NotContains(t, out.String(), "PRIVATE KEY")

		caCertPath := filepath.Join(pkiDir, pki.CACertFilename)
		caKeyPath := filepath.Join(pkiDir, pki.CAKeyFilename)
		keyInfo, err := os.Lstat(caKeyPath)
		require.NoError(t, err)
		assert.Equal(t, pki.CAKeyFileMode, keyInfo.Mode().Perm())

		// Re-running pki init without --force refuses to overwrite an existing CA.
		origCA, err := readRegularNoFollow(caCertPath)
		require.NoError(t, err)
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{
			"pki", "init", "--spec", h.specPath, "--out-dir", pkiDir,
		}, &out, &errBuf, h.deps)
		assert.Equal(t, 1, code)
		assert.Contains(t, errBuf.String(), pki.ErrRootCAExists.Error())
		afterRefusalCA, err := readRegularNoFollow(caCertPath)
		require.NoError(t, err)
		assert.Equal(t, origCA, afterRefusalCA)

		// Re-running pki init with --force overwrites the existing CA in a dedicated dir.
		forceDir := filepath.Join(t.TempDir(), "pki-force")
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{
			"pki", "init", "--spec", h.specPath, "--out-dir", forceDir,
		}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		firstForceCA, err := readRegularNoFollow(filepath.Join(forceDir, pki.CACertFilename))
		require.NoError(t, err)

		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{
			"pki", "init", "--spec", h.specPath, "--out-dir", forceDir, "--force",
		}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		secondForceCA, err := readRegularNoFollow(filepath.Join(forceDir, pki.CACertFilename))
		require.NoError(t, err)
		assert.NotEqual(t, firstForceCA, secondForceCA)

		// Default out-dir init writes into <stateDir>/pki.
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{"pki", "init", "--spec", h.specPath}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		_, err = os.Lstat(filepath.Join(h.deps.vmPaths.StateDir, "pki", pki.CACertFilename))
		require.NoError(t, err)

		// Issue leaf with text summary.
		out.Reset()
		errBuf.Reset()
		leafOutDir := filepath.Join(t.TempDir(), "leaves")
		code = run(context.Background(), []string{
			"pki", "issue",
			"--spec", h.specPath,
			"--ca-dir", pkiDir,
			"--dns-name", "api.cluster.internal",
			"--name", "edge-api",
			"--out-dir", leafOutDir,
			"--validity", "720h",
		}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		assert.Contains(t, out.String(), "Issued DNS-only server leaf")
		assert.Contains(t, out.String(), "api.cluster.internal")

		leafCertPath := filepath.Join(leafOutDir, "edge-api.crt")
		_, err = os.Lstat(leafCertPath)
		require.NoError(t, err)

		// Issue leaf emitting Kubernetes kubernetes.io/tls Secret YAML.
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{
			"pki", "issue",
			"--spec", h.specPath,
			"--ca-dir", pkiDir,
			"--dns-name", "svc.cluster.internal",
			"--tls-secret-namespace", "apps",
			"--tls-secret-name", "svc-tls",
		}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		assert.Contains(t, out.String(), "kind: Secret")
		assert.Contains(t, out.String(), "type: kubernetes.io/tls")
		assert.Contains(t, out.String(), "name: svc-tls")
		assert.Contains(t, out.String(), "namespace: apps")

		// Inspect leaf in text mode.
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{"pki", "inspect", "--cert", leafCertPath}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		assert.Contains(t, out.String(), "Subject: CN=api.cluster.internal")
		assert.Contains(t, out.String(), "IsCA: false")

		// Inspect CA in JSON mode.
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{"pki", "inspect", "--cert", caCertPath, "--json"}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		var info pki.CertInfo
		require.NoError(t, json.Unmarshal(out.Bytes(), &info))
		assert.True(t, info.IsCA)
		assert.Equal(t, 0, info.PathLen)

		// Verify Root CA only.
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{"pki", "verify", "--spec", h.specPath, "--ca", caCertPath}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		assert.Contains(t, out.String(), "OK: edge Root CA verified")

		// Verify CA + leaf chain (without --dns-name).
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{
			"pki", "verify", "--spec", h.specPath, "--ca", caCertPath, "--leaf", leafCertPath,
		}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		assert.Contains(t, out.String(), "server leaf chain verified")

		// Verify CA + leaf + exact --dns-name.
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{
			"pki", "verify", "--spec", h.specPath, "--ca", caCertPath, "--leaf", leafCertPath, "--dns-name", "api.cluster.internal",
		}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		assert.Contains(t, out.String(), "api.cluster.internal")
	})

	t.Run("negative PKI subcommand and flag validation", func(t *testing.T) {
		h := newCLIHarness(t)
		h.deps.now = func() time.Time { return fixedNow }

		pkiDir := filepath.Join(t.TempDir(), "pki")
		ca, err := pki.InitRootCA(&config.ClusterSpec{
			APIVersion: config.APIVersion,
			Kind:       config.Kind,
			Metadata:   config.MetadataSpec{Name: "berth"},
			VM:         config.DefaultSpec().VM,
			Kubernetes: config.DefaultSpec().Kubernetes,
			Network:    config.DefaultSpec().Network,
			PKI:        config.DefaultSpec().PKI,
		}, fixedNow)
		require.NoError(t, err)
		require.NoError(t, pki.SaveRootCA(pkiDir, ca))
		specObj, err := config.LoadFile(h.specPath)
		require.NoError(t, err)
		leaf, err := pki.IssueServerLeaf(specObj, ca, "ok.cluster.internal", pki.DefaultLeafValidity, fixedNow)
		require.NoError(t, err)
		require.NoError(t, pki.SaveLeaf(pkiDir, "ok", leaf))

		caPath := filepath.Join(pkiDir, pki.CACertFilename)
		leafPath := filepath.Join(pkiDir, "ok.crt")
		symlinkCert := filepath.Join(t.TempDir(), "link.crt")
		require.NoError(t, os.Symlink(caPath, symlinkCert))

		cases := []struct {
			name       string
			args       []string
			wantErrSub string
		}{
			{name: "missing pki subcommand", args: []string{"pki"}, wantErrSub: "requires subcommand"},
			{name: "unknown pki subcommand", args: []string{"pki", "rotate"}, wantErrSub: "unknown pki subcommand"},
			{name: "init missing spec", args: []string{"pki", "init"}, wantErrSub: "--spec"},
			{name: "init missing spec file", args: []string{"pki", "init", "--spec", "/nonexistent/spec.yaml"}, wantErrSub: "load cluster spec"},
			{name: "init trailing arg", args: []string{"pki", "init", "--spec", h.specPath, "extra"}, wantErrSub: "unexpected positional"},
			{name: "issue missing spec", args: []string{"pki", "issue", "--ca-dir", pkiDir, "--dns-name", "a.cluster.internal"}, wantErrSub: "--spec"},
			{name: "issue missing ca-dir", args: []string{"pki", "issue", "--spec", h.specPath, "--dns-name", "a.cluster.internal"}, wantErrSub: "--ca-dir"},
			{name: "issue missing dns-name", args: []string{"pki", "issue", "--spec", h.specPath, "--ca-dir", pkiDir}, wantErrSub: "--dns-name"},
			{name: "issue partial tls-secret flags", args: []string{"pki", "issue", "--spec", h.specPath, "--ca-dir", pkiDir, "--dns-name", "a.cluster.internal", "--tls-secret-namespace", "apps"}, wantErrSub: "--tls-secret-name"},
			{name: "issue outside privateDomain", args: []string{"pki", "issue", "--spec", h.specPath, "--ca-dir", pkiDir, "--dns-name", "evil.example.com"}, wantErrSub: "subdomain"},
			{name: "inspect missing cert", args: []string{"pki", "inspect"}, wantErrSub: "--cert"},
			{name: "inspect rejects symlink", args: []string{"pki", "inspect", "--cert", symlinkCert}, wantErrSub: "read certificate"},
			{name: "verify missing spec", args: []string{"pki", "verify", "--ca", caPath}, wantErrSub: "--spec"},
			{name: "verify missing ca", args: []string{"pki", "verify", "--spec", h.specPath}, wantErrSub: "--ca"},
			{name: "verify dns-name without leaf", args: []string{"pki", "verify", "--spec", h.specPath, "--ca", caPath, "--dns-name", "ok.cluster.internal"}, wantErrSub: "--leaf"},
			{name: "verify wrong dns-name fails", args: []string{"pki", "verify", "--spec", h.specPath, "--ca", caPath, "--leaf", leafPath, "--dns-name", "wrong.cluster.internal"}, wantErrSub: "do not include expected DNS name"},
			{name: "verify rejects symlink CA", args: []string{"pki", "verify", "--spec", h.specPath, "--ca", symlinkCert}, wantErrSub: "read CA certificate"},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var out, errBuf bytes.Buffer
				code := run(context.Background(), tc.args, &out, &errBuf, h.deps)
				assert.Equal(t, 1, code)
				assert.Contains(t, errBuf.String(), tc.wantErrSub)
			})
		}
	})
}

func TestCLIUpPhaseBWiring(t *testing.T) {
	k3sSHA := strings.Repeat("b", 64)

	t.Run("k3s-bin + k3s-sha256 injects distro/PSA/AppArmor Phase A files and runs Phase B", func(t *testing.T) {
		h := newCLIHarness(t)
		spec := config.DefaultSpec()
		spec.Security.AppArmorUsernsProfiles = []string{"sandbox-runner"}
		specJSON, err := spec.MarshalCanonicalJSON()
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(h.specPath, specJSON, 0o600))

		var out, errBuf bytes.Buffer
		args := []string{
			"up",
			"--spec", h.specPath,
			"--image", "/tmp/ubuntu.raw",
			"--image-sha256", h.validImageSHA,
			"--k3s-bin", "/tmp/k3s-arm64",
			"--k3s-sha256", k3sSHA,
		}
		code := run(context.Background(), args, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		assert.True(t, h.vmSvc.upCalled)
		assert.True(t, h.phaseBCalled)
		assert.Equal(t, "/tmp/k3s-arm64", h.phaseBK3sBin)
		assert.Equal(t, k3sSHA, h.phaseBK3sSHA)
		assert.Equal(t, defaultHelmBin, h.phaseBHelmBin)

		filePaths := make(map[string]bool)
		for _, f := range h.vmSvc.upOpts.PhaseAInputs.ExtraFiles {
			filePaths[f.Path] = true
		}
		assert.True(t, filePaths[distro.K3sConfigPath])
		assert.True(t, filePaths[distro.AuditPolicyPath])
		assert.True(t, filePaths[distro.K3sBinarySHA256Path])
		assert.True(t, filePaths[distro.AuditDropInPath])
		assert.True(t, filePaths[distro.BootstrapScriptPath])
		assert.True(t, filePaths[distro.KubeconfigScriptPath])
		assert.True(t, filePaths[security.PSAConfigPath])
		assert.True(t, filePaths[security.AppArmorProfileDir+"/berth-userns-sandbox-runner"])
		assert.True(t, filePaths[security.AppArmorLoaderUnitPath])
		assert.Contains(t, h.vmSvc.upOpts.PhaseAInputs.PostCommands, "systemctl enable berth-apparmor-userns.service")

		// Confirm zero path collisions with vm.RenderPhaseAUserData.
		userData, err := vm.RenderPhaseAUserData(h.vmSvc.upSpec, h.vmSvc.upOpts.PhaseAInputs)
		require.NoError(t, err)
		assert.Contains(t, userData, distro.K3sConfigPath)
		assert.Contains(t, userData, security.PSAConfigPath)
		assert.Contains(t, userData, security.AppArmorLoaderUnitPath)
	})

	t.Run("skip-phase-b logs Phase B skipped and does not run Phase B", func(t *testing.T) {
		h := newCLIHarness(t)
		var logBuf bytes.Buffer
		h.deps.logger = slog.New(slog.NewTextHandler(&logBuf, nil))

		var out, errBuf bytes.Buffer
		args := []string{
			"up",
			"--spec", h.specPath,
			"--image", "/tmp/ubuntu.raw",
			"--image-sha256", h.validImageSHA,
			"--k3s-bin", "/tmp/k3s-arm64",
			"--k3s-sha256", k3sSHA,
			"--skip-phase-b",
		}
		code := run(context.Background(), args, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		assert.True(t, h.vmSvc.upCalled)
		assert.False(t, h.phaseBCalled)
		assert.Contains(t, logBuf.String(), "Phase B skipped")
	})

	t.Run("pre-verifies real --k3s-bin SHA-256 before UpPhaseA and passes custom --helm-bin", func(t *testing.T) {
		tmpDir := t.TempDir()
		realK3s := filepath.Join(tmpDir, "k3s-arm64")
		payload := []byte("#!/bin/sh\necho k3s-binary-payload\n")
		require.NoError(t, os.WriteFile(realK3s, payload, 0o600))
		sum := sha256.Sum256(payload)
		realSHA := hex.EncodeToString(sum[:])

		emptyK3s := filepath.Join(tmpDir, "k3s-empty")
		require.NoError(t, os.WriteFile(emptyK3s, nil, 0o600))

		symlinkK3s := filepath.Join(tmpDir, "k3s-link")
		require.NoError(t, os.Symlink(realK3s, symlinkK3s))

		subDir := filepath.Join(tmpDir, "k3s-dir")
		require.NoError(t, os.MkdirAll(subDir, 0o750))

		negCases := []struct {
			name       string
			k3sPath    string
			sha        string
			wantErrSub string
		}{
			{
				name:       "missing k3s-bin aborts before UpPhaseA",
				k3sPath:    filepath.Join(tmpDir, "missing-k3s"),
				sha:        realSHA,
				wantErrSub: "verify --k3s-bin",
			},
			{
				name:       "symlink k3s-bin aborts before UpPhaseA",
				k3sPath:    symlinkK3s,
				sha:        realSHA,
				wantErrSub: "verify --k3s-bin",
			},
			{
				name:       "empty k3s-bin aborts before UpPhaseA",
				k3sPath:    emptyK3s,
				sha:        realSHA,
				wantErrSub: "must not be empty",
			},
			{
				name:       "directory k3s-bin aborts before UpPhaseA",
				k3sPath:    subDir,
				sha:        realSHA,
				wantErrSub: "must be a regular file",
			},
			{
				name:       "SHA-256 mismatch aborts before UpPhaseA",
				k3sPath:    realK3s,
				sha:        strings.Repeat("f", 64),
				wantErrSub: "SHA-256 mismatch",
			},
		}

		for _, tc := range negCases {
			t.Run(tc.name, func(t *testing.T) {
				h := newCLIHarness(t)
				h.deps.verifyK3sBin = nil // exercise default verifyRegularFileSHA256
				var out, errBuf bytes.Buffer
				code := run(context.Background(), []string{
					"up",
					"--spec", h.specPath,
					"--image", "/tmp/ubuntu.raw",
					"--image-sha256", h.validImageSHA,
					"--k3s-bin", tc.k3sPath,
					"--k3s-sha256", tc.sha,
				}, &out, &errBuf, h.deps)
				assert.Equal(t, 1, code)
				assert.Contains(t, errBuf.String(), tc.wantErrSub)
				assert.False(t, h.vmSvc.upCalled, "UpPhaseA must not run when --k3s-bin pre-verification fails")
				assert.False(t, h.phaseBCalled)
			})
		}

		h := newCLIHarness(t)
		h.deps.verifyK3sBin = verifyRegularFileSHA256
		realHelm := filepath.Join(tmpDir, "helm-bin")
		helmPayload := []byte("#!/bin/sh\necho helm\n")
		writeTestExecutable(t, realHelm, helmPayload, 0o755)
		helmSum := sha256.Sum256(helmPayload)
		realHelmSHA := hex.EncodeToString(helmSum[:])

		h.deps.verifyHelmBin = verifyHelmBinary
		var out, errBuf bytes.Buffer
		code := run(context.Background(), []string{
			"up",
			"--spec", h.specPath,
			"--image", "/tmp/ubuntu.raw",
			"--image-sha256", h.validImageSHA,
			"--k3s-bin", realK3s,
			"--k3s-sha256", realSHA,
			"--helm-bin", realHelm,
			"--helm-sha256", realHelmSHA,
		}, &out, &errBuf, h.deps)
		assert.Equal(t, 0, code, errBuf.String())
		assert.True(t, h.vmSvc.upCalled)
		assert.True(t, h.phaseBCalled)
		assert.Equal(t, realHelm, h.phaseBHelmBin)
		assert.Equal(t, realHelmSHA, h.phaseBHelmSHA)

		// Invalid helm binary (world-writable or SHA mismatch) aborts BEFORE UpPhaseA.
		worldWritableHelm := filepath.Join(tmpDir, "helm-ww")
		writeTestExecutable(t, worldWritableHelm, helmPayload, 0o757)

		hBad := newCLIHarness(t)
		hBad.deps.verifyK3sBin = verifyRegularFileSHA256
		hBad.deps.verifyHelmBin = nil // exercise default verifyHelmBinary
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{
			"up",
			"--spec", hBad.specPath,
			"--image", "/tmp/ubuntu.raw",
			"--image-sha256", hBad.validImageSHA,
			"--k3s-bin", realK3s,
			"--k3s-sha256", realSHA,
			"--helm-bin", worldWritableHelm,
		}, &out, &errBuf, hBad.deps)
		assert.Equal(t, 1, code)
		assert.Contains(t, errBuf.String(), "group- or world-writable")
		assert.False(t, hBad.vmSvc.upCalled, "UpPhaseA must not run when --helm-bin custody check fails")
	})

	t.Run("Phase B flag and runner negatives", func(t *testing.T) {
		cases := []struct {
			name       string
			args       []string
			setup      func(h *cliHarness)
			wantErrSub string
		}{
			{
				name:       "k3s-bin without k3s-sha256 rejected",
				args:       []string{"up", "--spec", "USE_SPEC", "--image", "/tmp/a.raw", "--image-sha256", strings.Repeat("a", 64), "--k3s-bin", "/tmp/k3s"},
				wantErrSub: "--k3s-sha256",
			},
			{
				name:       "k3s-bin with invalid hex k3s-sha256 rejected",
				args:       []string{"up", "--spec", "USE_SPEC", "--image", "/tmp/a.raw", "--image-sha256", strings.Repeat("a", 64), "--k3s-bin", "/tmp/k3s", "--k3s-sha256", "not-hex"},
				wantErrSub: "--k3s-sha256",
			},
			{
				name:       "k3s-sha256 without k3s-bin rejected",
				args:       []string{"up", "--spec", "USE_SPEC", "--image", "/tmp/a.raw", "--image-sha256", strings.Repeat("a", 64), "--k3s-sha256", k3sSHA},
				wantErrSub: "requires --k3s-bin",
			},
			{
				name:       "relative k3s-bin rejected",
				args:       []string{"up", "--spec", "USE_SPEC", "--image", "/tmp/a.raw", "--image-sha256", strings.Repeat("a", 64), "--k3s-bin", "relative/k3s", "--k3s-sha256", k3sSHA},
				wantErrSub: "clean absolute path",
			},
			{
				name:       "relative helm-bin rejected",
				args:       []string{"up", "--spec", "USE_SPEC", "--image", "/tmp/a.raw", "--image-sha256", strings.Repeat("a", 64), "--helm-bin", "helm"},
				wantErrSub: "up --helm-bin",
			},
			{
				name:       "invalid helm-sha256 rejected",
				args:       []string{"up", "--spec", "USE_SPEC", "--image", "/tmp/a.raw", "--image-sha256", strings.Repeat("a", 64), "--helm-sha256", "not-hex"},
				wantErrSub: "up --helm-sha256",
			},
			{
				name: "Phase B bootstrap error propagated",
				args: []string{"up", "--spec", "USE_SPEC", "--image", "/tmp/a.raw", "--image-sha256", strings.Repeat("a", 64), "--k3s-bin", "/tmp/k3s", "--k3s-sha256", k3sSHA},
				setup: func(h *cliHarness) {
					h.phaseBErr = errors.New("k3s failed")
				},
				wantErrSub: "phase B bootstrap: k3s failed",
			},
			{
				name: "nil runPhaseB returns clear error",
				args: []string{"up", "--spec", "USE_SPEC", "--image", "/tmp/a.raw", "--image-sha256", strings.Repeat("a", 64), "--k3s-bin", "/tmp/k3s", "--k3s-sha256", k3sSHA},
				setup: func(h *cliHarness) {
					h.deps.runPhaseB = nil
				},
				wantErrSub: "not configured",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h := newCLIHarness(t)
				if tc.setup != nil {
					tc.setup(h)
				}
				args := append([]string(nil), tc.args...)
				for i, a := range args {
					if a == "USE_SPEC" {
						args[i] = h.specPath
					}
				}
				var out, errBuf bytes.Buffer
				code := run(context.Background(), args, &out, &errBuf, h.deps)
				assert.Equal(t, 1, code)
				assert.Contains(t, errBuf.String(), tc.wantErrSub)
			})
		}
	})
}

func TestCLIVerifyClusterAndPKIDir(t *testing.T) {
	h := newCLIHarness(t)
	h.verifySvc.report = &verify.Report{
		Suite:  verify.SuiteCluster,
		Passed: 8,
		Results: []verify.CheckResult{
			{ID: verify.GateVBK8S, Name: "k3s", Status: verify.StatusPass, Details: "ok"},
		},
	}
	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{
		"verify", "--suite", verify.SuiteCluster, "--pki-dir", "/tmp/custom-pki",
	}, &out, &errBuf, h.deps)
	assert.Equal(t, 0, code, errBuf.String())
	assert.Equal(t, verify.SuiteCluster, h.verifySvc.suite)
	assert.Equal(t, "/tmp/custom-pki", h.verifyPKIDir)
	assert.Contains(t, out.String(), "[PASS] V-B-K8S")
}

type fakeDistroApplier struct {
	appliedManifests [][]byte
	patchedCMs       map[string]map[string]string
	patchedAnns      map[string]string
	waitedDeps       []string
	closed           bool
	applyErr         error
	notAfter         time.Time
}

func (f *fakeDistroApplier) ClientCertNotAfter() time.Time { return f.notAfter }

func (f *fakeDistroApplier) Readyz(_ context.Context) error { return nil }
func (f *fakeDistroApplier) ApplyManifest(_ context.Context, yamlDoc []byte) error {
	if f.applyErr != nil {
		return f.applyErr
	}
	f.appliedManifests = append(f.appliedManifests, append([]byte(nil), yamlDoc...))
	return nil
}
func (f *fakeDistroApplier) GetObject(_ context.Context, _ string) ([]byte, error) { return nil, nil }
func (f *fakeDistroApplier) PatchJSONMerge(_ context.Context, _ string, _ []byte) error {
	return nil
}
func (f *fakeDistroApplier) PatchConfigMapData(_ context.Context, ns, name string, data map[string]string) error {
	if f.patchedCMs == nil {
		f.patchedCMs = make(map[string]map[string]string)
	}
	f.patchedCMs[ns+"/"+name] = data
	return nil
}
func (f *fakeDistroApplier) PatchDeploymentPodAnnotation(_ context.Context, ns, name, key, value string) error {
	if f.patchedAnns == nil {
		f.patchedAnns = make(map[string]string)
	}
	f.patchedAnns[ns+"/"+name+":"+key] = value
	return nil
}
func (f *fakeDistroApplier) WaitDeploymentReady(_ context.Context, ns, name string, _ time.Duration) error {
	f.waitedDeps = append(f.waitedDeps, ns+"/"+name)
	return nil
}
func (f *fakeDistroApplier) WaitDaemonSetReady(_ context.Context, _, _ string, _ time.Duration) error {
	return nil
}
func (f *fakeDistroApplier) CloseIdleConnections() { f.closed = true }

func TestPFK8sHookAndLeaseApplier(t *testing.T) {
	spec := config.DefaultSpec()
	lease := transport.LeaseTuple{
		BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
		VMNetGateway: netip.MustParseAddr("192.168.64.1"),
		VMIP:         netip.MustParseAddr("192.168.64.2"),
	}

	t.Run("pfK8sHook executes full cni.Reconciler sequence and closes client", func(t *testing.T) {
		var sshCmds []string
		runner := mockRunnerFunc(func(cmd transport.CmdSpec) (transport.CmdResult, error) {
			sep := -1
			for i, a := range cmd.Args {
				if a == "--" {
					sep = i
					break
				}
			}
			require.GreaterOrEqual(t, sep, 0)
			remote := strings.Join(cmd.Args[sep+1:], " ")
			sshCmds = append(sshCmds, remote)
			if remote == "sudo -n "+distro.KubeconfigScriptPath {
				return transport.CmdResult{Stdout: []byte("fake-kubeconfig")}, nil
			}
			if remote == "sudo -n "+cni.GuestMaintBin+" dns-probe" {
				return transport.CmdResult{}, nil
			}
			return transport.CmdResult{}, errors.New("unexpected remote: " + remote)
		})

		fakeK8s := &fakeDistroApplier{}
		factoryCalls := 0
		hook := &pfK8sHook{
			paths:  transport.DefaultPaths(),
			runner: runner,
			newClient: func(_ *config.ClusterSpec, caPEM, kc []byte) (distro.K8sApplier, error) {
				factoryCalls++
				assert.Equal(t, "ca-v1", string(caPEM))
				assert.Equal(t, "fake-kubeconfig", string(kc))
				return fakeK8s, nil
			},
			logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
			waitTimeout: 5 * time.Second,
		}

		require.NoError(t, hook.ReconcileLease(context.Background(), &spec, lease, []byte("ca-v1")))
		assert.Equal(t, 1, factoryCalls, "single kubeconfig mint reused within one reconcile cycle")
		assert.Len(t, fakeK8s.appliedManifests, 2)
		assert.Equal(t, "forward . 192.168.64.1:53\n", fakeK8s.patchedCMs["kube-system/berth-upstream-dns"]["upstream.conf"])
		assert.Equal(t, cni.UpstreamDNSSHA256(lease.VMNetGateway), fakeK8s.patchedAnns["kube-system/coredns:"+cni.UpstreamDNSAnnotationKey])
		assert.Equal(t, []string{"kube-system/coredns"}, fakeK8s.waitedDeps)
		assert.True(t, fakeK8s.closed)
		assert.Equal(t, []string{
			"sudo -n " + distro.KubeconfigScriptPath,
			"sudo -n " + cni.GuestMaintBin + " dns-probe",
		}, sshCmds)
	})

	t.Run("k8sLeaseApplier re-mints when CA rotates and rejects empty CA or SSH errors", func(t *testing.T) {
		mintCount := 0
		sshErr := error(nil)
		runner := mockRunnerFunc(func(_ transport.CmdSpec) (transport.CmdResult, error) {
			if sshErr != nil {
				return transport.CmdResult{}, sshErr
			}
			mintCount++
			return transport.CmdResult{Stdout: []byte("kc")}, nil
		})
		sshClient, err := transport.NewSSHClient(transport.DefaultPaths(), netip.MustParseAddr("10.99.0.1"), runner)
		require.NoError(t, err)

		firstClient := &fakeDistroApplier{}
		secondClient := &fakeDistroApplier{}
		clients := []*fakeDistroApplier{firstClient, secondClient}
		idx := 0
		applier := newK8sLeaseApplier(&spec, sshClient, func(_ *config.ClusterSpec, _, _ []byte) (distro.K8sApplier, error) {
			c := clients[idx]
			idx++
			return c, nil
		}, 0)

		require.ErrorContains(t, applier.ApplyManifest(context.Background(), nil, []byte("x")), "must not be empty")
		require.NoError(t, applier.ApplyManifest(context.Background(), []byte("ca-1"), []byte("doc1")))
		require.NoError(t, applier.PatchConfigMap(context.Background(), []byte("ca-1"), "kube-system", "cm", map[string]string{"k": "v"}))
		assert.Equal(t, 1, mintCount)
		assert.False(t, firstClient.closed)

		// CA rotation closes previous client and mints a fresh one.
		require.NoError(t, applier.PatchDeploymentAnnotation(context.Background(), []byte("ca-2"), "kube-system", "coredns", "k", "v"))
		assert.True(t, firstClient.closed)
		assert.Equal(t, 2, mintCount)
		require.NoError(t, applier.WaitDeploymentReady(context.Background(), []byte("ca-2"), "kube-system", "coredns"))
		applier.close()
		assert.True(t, secondClient.closed)

		// SSH error propagates cleanly across all K8sApplier methods.
		sshErr = errors.New("ssh denied")
		require.ErrorContains(t, applier.ApplyManifest(context.Background(), []byte("ca-3"), []byte("doc")), "mint operator kubeconfig")
		require.ErrorContains(t, applier.PatchConfigMap(context.Background(), []byte("ca-3"), "kube-system", "cm", map[string]string{"k": "v"}), "mint operator kubeconfig")
		require.ErrorContains(t, applier.PatchDeploymentAnnotation(context.Background(), []byte("ca-3"), "kube-system", "coredns", "k", "v"), "mint operator kubeconfig")
		require.ErrorContains(t, applier.WaitDeploymentReady(context.Background(), []byte("ca-3"), "kube-system", "coredns"), "mint operator kubeconfig")

		// Factory error propagates cleanly.
		sshErr = nil
		badApplier := newK8sLeaseApplier(&spec, sshClient, func(_ *config.ClusterSpec, _, _ []byte) (distro.K8sApplier, error) {
			return nil, errors.New("bad tls cert")
		}, 0)
		require.ErrorContains(t, badApplier.ApplyManifest(context.Background(), []byte("ca-4"), []byte("doc")), "bad tls cert")
	})

	t.Run("k8sLeaseApplier refreshes cached client within 5m of ClientCertNotAfter", func(t *testing.T) {
		baseNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		curNow := baseNow

		mintCount := 0
		runner := mockRunnerFunc(func(_ transport.CmdSpec) (transport.CmdResult, error) {
			mintCount++
			return transport.CmdResult{Stdout: []byte("kc")}, nil
		})
		sshClient, err := transport.NewSSHClient(transport.DefaultPaths(), netip.MustParseAddr("10.99.0.1"), runner)
		require.NoError(t, err)

		firstClient := &fakeDistroApplier{notAfter: baseNow.Add(8 * time.Hour)}
		secondClient := &fakeDistroApplier{notAfter: baseNow.Add(16 * time.Hour)}
		clients := []*fakeDistroApplier{firstClient, secondClient}
		idx := 0

		applier := newK8sLeaseApplier(&spec, sshClient, func(_ *config.ClusterSpec, _, _ []byte) (distro.K8sApplier, error) {
			c := clients[idx]
			idx++
			return c, nil
		}, 0)
		applier.now = func() time.Time { return curNow }

		// Initial mint and reuse well before expiry.
		require.NoError(t, applier.ApplyManifest(context.Background(), []byte("ca-1"), []byte("doc1")))
		curNow = baseNow.Add(7*time.Hour + 54*time.Minute)
		require.NoError(t, applier.ApplyManifest(context.Background(), []byte("ca-1"), []byte("doc2")))
		assert.Equal(t, 1, mintCount)
		assert.False(t, firstClient.closed)

		// Advancing to exactly 5m before NotAfter closes old client and re-mints.
		curNow = baseNow.Add(7*time.Hour + 55*time.Minute)
		require.NoError(t, applier.ApplyManifest(context.Background(), []byte("ca-1"), []byte("doc3")))
		assert.Equal(t, 2, mintCount)
		assert.True(t, firstClient.closed)
		assert.False(t, secondClient.closed)

		// Second client stays cached until 5m before its own NotAfter.
		curNow = baseNow.Add(15 * time.Hour)
		require.NoError(t, applier.ApplyManifest(context.Background(), []byte("ca-1"), []byte("doc4")))
		assert.Equal(t, 2, mintCount)
		applier.close()
		assert.True(t, secondClient.closed)
	})

	t.Run("pfK8sHook rejects nil spec", func(t *testing.T) {
		hook := &pfK8sHook{paths: transport.DefaultPaths()}
		require.ErrorContains(t, hook.ReconcileLease(context.Background(), nil, lease, []byte("ca")), "must not be nil")
	})
}

func TestPhaseBManifestProviderAndLeaseWait(t *testing.T) {
	spec := config.DefaultSpec()
	lease := transport.LeaseTuple{
		BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
		VMNetGateway: netip.MustParseAddr("192.168.64.1"),
		VMIP:         netip.MustParseAddr("192.168.64.2"),
	}

	t.Run("resolveAndVerifyHelmBinary enforces executable, non-writable, SHA-256, and root uid custody", func(t *testing.T) {
		tmpDir := t.TempDir()
		realHelm := filepath.Join(tmpDir, "helm")
		payload := []byte("#!/bin/sh\nexit 0\n")
		writeTestExecutable(t, realHelm, payload, 0o755)
		sum := sha256.Sum256(payload)
		wantSHA := hex.EncodeToString(sum[:])

		resolvedReal, err := filepath.EvalSymlinks(realHelm)
		require.NoError(t, err)

		// Symlink to valid executable resolves cleanly to the real file path.
		linkHelm := filepath.Join(tmpDir, "helm-link")
		require.NoError(t, os.Symlink(realHelm, linkHelm))
		gotPath, err := resolveAndVerifyHelmBinary(linkHelm, wantSHA, 501)
		require.NoError(t, err)
		assert.Equal(t, resolvedReal, gotPath)

		// Non-executable file rejected.
		nonExec := filepath.Join(tmpDir, "helm-nonexec")
		writeTestExecutable(t, nonExec, payload, 0o644)
		_, err = resolveAndVerifyHelmBinary(nonExec, "", 501)
		require.ErrorContains(t, err, "must be executable")

		// Group-writable file rejected.
		groupWritable := filepath.Join(tmpDir, "helm-gw")
		writeTestExecutable(t, groupWritable, payload, 0o775)
		_, err = resolveAndVerifyHelmBinary(groupWritable, "", 501)
		require.ErrorContains(t, err, "group- or world-writable")

		// World-writable file rejected.
		worldWritable := filepath.Join(tmpDir, "helm-ww")
		writeTestExecutable(t, worldWritable, payload, 0o757)
		_, err = resolveAndVerifyHelmBinary(worldWritable, "", 501)
		require.ErrorContains(t, err, "group- or world-writable")

		// Directory rejected.
		dirPath := filepath.Join(tmpDir, "helm-dir")
		require.NoError(t, os.MkdirAll(dirPath, 0o750))
		_, err = resolveAndVerifyHelmBinary(dirPath, "", 501)
		require.ErrorContains(t, err, "must be a regular file")

		// SHA-256 mismatch rejected.
		_, err = resolveAndVerifyHelmBinary(realHelm, strings.Repeat("e", 64), 501)
		require.ErrorContains(t, err, "SHA-256 mismatch")

		// Under euid == 0, non-root-owned binary is rejected unless --helm-sha256 is pinned.
		if os.Getuid() != 0 {
			_, err = resolveAndVerifyHelmBinary(realHelm, "", 0)
			require.ErrorContains(t, err, "pass --helm-sha256")

			gotPinned, err := resolveAndVerifyHelmBinary(realHelm, wantSHA, 0)
			require.NoError(t, err)
			assert.Equal(t, resolvedReal, gotPinned)
		}
	})

	t.Run("RenderCilium pipes cni.RenderCiliumValues into verified helm template with --kube-version", func(t *testing.T) {
		tmpDir := t.TempDir()
		realHelm := filepath.Join(tmpDir, "helm")
		payload := []byte("#!/bin/sh\nexit 0\n")
		writeTestExecutable(t, realHelm, payload, 0o755)
		sum := sha256.Sum256(payload)
		helmSHA := hex.EncodeToString(sum[:])
		linkHelm := filepath.Join(tmpDir, "helm-symlink")
		require.NoError(t, os.Symlink(realHelm, linkHelm))
		resolvedReal, err := filepath.EvalSymlinks(realHelm)
		require.NoError(t, err)

		var sawArgs []string
		var sawStdin string
		runner := mockRunnerFunc(func(cmd transport.CmdSpec) (transport.CmdResult, error) {
			assert.Equal(t, resolvedReal, cmd.Name, "runHelmTemplate must execute verified resolved path")
			sawArgs = cmd.Args
			b, err := io.ReadAll(cmd.Stdin)
			require.NoError(t, err)
			sawStdin = string(b)
			return transport.CmdResult{Stdout: []byte("apiVersion: apps/v1\nkind: DaemonSet\nmetadata:\n  name: cilium\n  namespace: kube-system\n")}, nil
		})
		prov := newPhaseBManifestProvider(runner, linkHelm, helmSHA)
		manifest, err := prov.RenderCilium(context.Background(), &spec)
		require.NoError(t, err)
		assert.Contains(t, string(manifest), "name: cilium")
		assert.Contains(t, sawArgs, "template")
		assert.Contains(t, sawArgs, strings.TrimPrefix(spec.Kubernetes.Versions.Cilium, "v"))
		wantKubeVer, err := extractKubeSemver(spec.Kubernetes.Versions.K3s)
		require.NoError(t, err)
		assert.NotContains(t, wantKubeVer, "v")
		assert.NotContains(t, wantKubeVer, "+")
		kubeIdx := -1
		for i, a := range sawArgs {
			if a == "--kube-version" {
				kubeIdx = i
				break
			}
		}
		require.GreaterOrEqual(t, kubeIdx, 0, "expected --kube-version flag in helm template args")
		require.Less(t, kubeIdx+1, len(sawArgs))
		assert.Equal(t, wantKubeVer, sawArgs[kubeIdx+1])
		assert.Contains(t, sawStdin, "kubeProxyReplacement: true")
		assert.Contains(t, sawStdin, "secretSync:")

		prov.renderCilium = func(_ context.Context, ver string, vals []byte) ([]byte, error) {
			assert.Equal(t, spec.Kubernetes.Versions.Cilium, ver)
			assert.NotEmpty(t, vals)
			return []byte("kind: Custom\n"), nil
		}
		customOut, err := prov.RenderCilium(context.Background(), &spec)
		require.NoError(t, err)
		assert.Equal(t, "kind: Custom\n", string(customOut))

		policies, err := prov.RenderPolicies(context.Background(), &spec, lease)
		require.NoError(t, err)
		assert.Contains(t, string(policies), cni.LBIPPoolName)
		assert.Contains(t, string(policies), cni.DenyExternalIngressCCNPName)

		admission, err := prov.RenderAdmission(context.Background(), &spec)
		require.NoError(t, err)
		assert.Contains(t, string(admission), security.ServiceExposurePolicyName)
		assert.Contains(t, string(admission), security.PolicyLockPolicyName)
	})

	t.Run("RenderCilium rejects relative helm binary, bad custody, empty output, and command errors", func(t *testing.T) {
		tmpDir := t.TempDir()
		realHelm := filepath.Join(tmpDir, "helm")
		writeTestExecutable(t, realHelm, []byte("#!/bin/sh\n"), 0o755)

		relProv := newPhaseBManifestProvider(mockRunnerFunc(func(_ transport.CmdSpec) (transport.CmdResult, error) {
			t.Fatal("relative helm binary must never be executed")
			return transport.CmdResult{}, nil
		}), "helm", "")
		_, err := relProv.RenderCilium(context.Background(), &spec)
		require.ErrorContains(t, err, "clean absolute path")

		badSHAProv := newPhaseBManifestProvider(mockRunnerFunc(func(_ transport.CmdSpec) (transport.CmdResult, error) {
			t.Fatal("SHA-mismatched helm binary must never be executed")
			return transport.CmdResult{}, nil
		}), realHelm, strings.Repeat("0", 64))
		_, err = badSHAProv.RenderCilium(context.Background(), &spec)
		require.ErrorContains(t, err, "SHA-256 mismatch")

		emptyProv := newPhaseBManifestProvider(mockRunnerFunc(func(_ transport.CmdSpec) (transport.CmdResult, error) {
			return transport.CmdResult{Stdout: []byte("   \n")}, nil
		}), realHelm, "")
		_, err = emptyProv.RenderCilium(context.Background(), &spec)
		require.ErrorContains(t, err, "empty Cilium manifest")

		errProv := newPhaseBManifestProvider(mockRunnerFunc(func(_ transport.CmdSpec) (transport.CmdResult, error) {
			return transport.CmdResult{}, errors.New("helm not found")
		}), realHelm, "")
		_, err = errProv.RenderCilium(context.Background(), &spec)
		require.ErrorContains(t, err, "helm not found")
	})

	t.Run("waitLiveLeaseTuple resolves matching bridge100 lease and times out cleanly", func(t *testing.T) {
		leaseFile := filepath.Join(t.TempDir(), "dhcpd_leases")
		require.NoError(t, os.WriteFile(leaseFile, []byte(`{
	name=berth
	ip_address=192.168.64.2
	hw_address=1,52:54:0:a:b:c
	lease=0x67000010
}
`), 0o600))
		tPaths := transport.DefaultPaths()
		tPaths.DHCPDLeases = leaseFile

		attempts := 0
		runner := mockRunnerFunc(func(_ transport.CmdSpec) (transport.CmdResult, error) {
			attempts++
			if attempts == 1 {
				return transport.CmdResult{Stderr: []byte("interface bridge100 does not exist")}, errors.New("not ready")
			}
			return transport.CmdResult{Stdout: []byte("bridge100: flags=8863<UP>\n\tinet 192.168.64.1 netmask 0xffffff00 broadcast 192.168.64.255\n")}, nil
		})
		got, err := waitLiveLeaseTuple(context.Background(), tPaths, runner, &spec, 500*time.Millisecond, 5*time.Millisecond)
		require.NoError(t, err)
		assert.Equal(t, lease, got)
		assert.Equal(t, 2, attempts)

		// Timeout when bridge100 never appears.
		neverRunner := mockRunnerFunc(func(_ transport.CmdSpec) (transport.CmdResult, error) {
			return transport.CmdResult{Stderr: []byte("interface bridge100 does not exist")}, errors.New("not ready")
		})
		_, err = waitLiveLeaseTuple(context.Background(), tPaths, neverRunner, &spec, 25*time.Millisecond, 5*time.Millisecond)
		require.ErrorContains(t, err, "timed out waiting for vmnet lease")
	})

	t.Run("runPhaseBBootstrap wires lease lookup, SSH client, and BootstrapPhaseB", func(t *testing.T) {
		dir := t.TempDir()
		leaseFile := filepath.Join(dir, "dhcpd_leases")
		require.NoError(t, os.WriteFile(leaseFile, []byte(`{
	name=berth
	ip_address=192.168.64.2
	hw_address=1,52:54:0:a:b:c
	lease=0x67000010
}
`), 0o600))
		tPaths := transport.DefaultPaths()
		tPaths.StateDir = dir
		tPaths.DHCPDLeases = leaseFile
		tPaths.K8sAPICA = filepath.Join(dir, "k8s-api-ca.pem")
		tPaths.ClusterSpec = filepath.Join(dir, "cluster-spec.json")
		specJSON, err := spec.MarshalCanonicalJSON()
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(tPaths.ClusterSpec, specJSON, 0o600))

		// Bridge resolves immediately; SSH probe succeeds, then MaintOpen fails fast so
		// we exercise full runPhaseBBootstrap wiring without a real guest.
		runner := mockRunnerFunc(func(cmd transport.CmdSpec) (transport.CmdResult, error) {
			if cmd.Name == tPaths.IfconfigBin {
				return transport.CmdResult{Stdout: []byte("bridge100: flags=8863<UP>\n\tinet 192.168.64.1 netmask 0xffffff00 broadcast 192.168.64.255\n")}, nil
			}
			if cmd.Name == tPaths.SSHBin {
				if len(cmd.Args) > 0 && cmd.Args[len(cmd.Args)-1] == "true" {
					return transport.CmdResult{}, nil
				}
				return transport.CmdResult{}, errors.New("maint-open-stub-err")
			}
			return transport.CmdResult{}, errors.New("unexpected command")
		})
		err = runPhaseBBootstrap(
			context.Background(),
			tPaths,
			runner,
			slog.New(slog.NewTextHandler(io.Discard, nil)),
			&spec,
			"/tmp/k3s-arm64",
			strings.Repeat("b", 64),
			defaultHelmBin,
			"",
		)
		require.ErrorContains(t, err, "maint-open-stub-err")

		// Pre-canceled context returns lease resolution failure cleanly.
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		err = runPhaseBBootstrap(
			canceledCtx,
			tPaths,
			mockRunnerFunc(func(_ transport.CmdSpec) (transport.CmdResult, error) {
				return transport.CmdResult{Stderr: []byte("interface bridge100 does not exist")}, errors.New("no bridge")
			}),
			nil,
			&spec,
			"/tmp/k3s-arm64",
			strings.Repeat("b", 64),
			defaultHelmBin,
			"",
		)
		require.ErrorContains(t, err, "resolve live vmnet lease")
	})
}
