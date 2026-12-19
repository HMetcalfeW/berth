package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/config"
)

func testSpec(t *testing.T) *config.ClusterSpec {
	t.Helper()
	spec := config.DefaultSpec()
	require.NoError(t, spec.Validate())
	return &spec
}

func testTime() time.Time {
	return time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
}

func newTestCA(t *testing.T, spec *config.ClusterSpec, now time.Time) *RootCA {
	t.Helper()
	ca, err := InitRootCA(spec, now)
	require.NoError(t, err)
	return ca
}

func newECDSAP256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

func mustMarshalASN1(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	require.NoError(t, err)
	return b
}

func buildCustomCertPEM(t *testing.T, tmpl, parent *x509.Certificate, pub, signer any) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	require.NoError(t, err)
	return encodeCertPEM(der)
}

func baseRootTemplate(t *testing.T, key *ecdsa.PrivateKey, now time.Time) *x509.Certificate {
	t.Helper()
	ski, err := subjectKeyID(&key.PublicKey)
	require.NoError(t, err)
	return &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject: pkix.Name{
			CommonName:   "berth-test-edge-root-ca",
			Organization: []string{"berth"},
		},
		NotBefore:                   now,
		NotAfter:                    now.Add(DefaultRootValidity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		SubjectKeyId:                ski,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{config.DefaultPrivateDomain},
		PermittedIPRanges: []*net.IPNet{
			{IP: net.IPv4(10, 99, 1, 0).To4(), Mask: net.CIDRMask(24, 32)},
		},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
}

func baseLeafTemplate(t *testing.T, ca *RootCA, pub *ecdsa.PublicKey, dnsName string, now time.Time) *x509.Certificate {
	t.Helper()
	ski, err := subjectKeyID(pub)
	require.NoError(t, err)
	return &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject: pkix.Name{
			CommonName:   dnsName,
			Organization: []string{"berth"},
		},
		NotBefore:             now,
		NotAfter:              now.Add(DefaultLeafValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ca.Cert.SubjectKeyId,
		DNSNames:              []string{dnsName},
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
}

func TestInitRootCAAndInspect(t *testing.T) {
	now := testTime()
	spec := testSpec(t)

	ca, err := InitRootCA(spec, now)
	require.NoError(t, err)
	require.NotNil(t, ca)
	require.NotNil(t, ca.Cert)
	require.NotNil(t, ca.Key)

	assert.Equal(t, elliptic.P256(), ca.Key.Curve)
	assert.Equal(t, x509.ECDSAWithSHA256, ca.Cert.SignatureAlgorithm)
	assert.Positive(t, ca.Cert.SerialNumber.Sign())
	assert.LessOrEqual(t, ca.Cert.SerialNumber.BitLen(), 128)
	assert.NotEmpty(t, ca.Cert.SubjectKeyId)
	assert.True(t, ca.Cert.BasicConstraintsValid)
	assert.True(t, ca.Cert.IsCA)
	assert.Equal(t, 0, ca.Cert.MaxPathLen)
	assert.True(t, ca.Cert.MaxPathLenZero)
	assert.True(t, ca.Cert.PermittedDNSDomainsCritical)
	assert.Equal(t, []string{"cluster.internal"}, ca.Cert.PermittedDNSDomains)
	require.Len(t, ca.Cert.PermittedIPRanges, 1)
	assert.Equal(t, "10.99.1.0/24", ca.Cert.PermittedIPRanges[0].String())
	assert.Equal(t, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, ca.Cert.KeyUsage)
	assert.Equal(t, now.Add(-ClockSkewBackdate), ca.Cert.NotBefore)
	assert.Equal(t, now.Add(DefaultRootValidity), ca.Cert.NotAfter)

	require.NoError(t, VerifyRootCA(spec, ca.CertPEM, now))
	require.NoError(t, VerifyRootCA(spec, ca.CertPEM, now.Add(-4*time.Minute)))
	require.Error(t, VerifyRootCA(spec, ca.CertPEM, now.Add(-6*time.Minute)))
	require.NoError(t, VerifyRootCA(spec, ca.CertPEM, now.Add(5*365*24*time.Hour)))

	info, err := InspectPEM(ca.CertPEM, now)
	require.NoError(t, err)
	assert.Contains(t, info.Subject, "berth-berth-edge-root-ca")
	assert.Equal(t, info.Subject, info.Issuer)
	assert.NotEmpty(t, info.Serial)
	assert.Empty(t, info.DNSNames)
	assert.Empty(t, info.IPAddresses)
	assert.True(t, info.IsCA)
	assert.Equal(t, 0, info.PathLen)
	assert.Equal(t, now.Add(-ClockSkewBackdate), info.NotBefore)
	assert.Equal(t, now.Add(DefaultRootValidity), info.NotAfter)
	assert.Equal(t, 3650, info.DaysRemaining)
	assert.Len(t, info.SHA256Fingerprint, 64)

	t.Run("long cluster name caps Root CA CommonName to 64 chars", func(t *testing.T) {
		longSpec := testSpec(t)
		longSpec.Metadata.Name = strings.Repeat("a", 63)
		require.NoError(t, longSpec.Validate())

		longCA, err := InitRootCA(longSpec, now)
		require.NoError(t, err)
		assert.LessOrEqual(t, len(longCA.Cert.Subject.CommonName), maxCommonNameLen)
		assert.NoError(t, VerifyRootCA(longSpec, longCA.CertPEM, now))
	})

	t.Run("multiple permitted IP ranges", func(t *testing.T) {
		multiSpec := testSpec(t)
		multiSpec.PKI.PermittedIPRanges = []string{"10.99.1.0/25", "10.99.1.128/25"}
		require.NoError(t, multiSpec.Validate())

		multiCA, err := InitRootCA(multiSpec, time.Time{})
		require.NoError(t, err)
		assert.NoError(t, VerifyRootCA(multiSpec, multiCA.CertPEM, time.Time{}))
		assert.Error(t, VerifyRootCA(spec, multiCA.CertPEM, time.Time{}))
	})

	t.Run("invalid specs rejected", func(t *testing.T) {
		_, err := InitRootCA(nil, now)
		require.Error(t, err)

		badSpec := testSpec(t)
		badSpec.PKI.PrivateDomain = "bad"
		_, err = InitRootCA(badSpec, now)
		assert.Error(t, err)
	})
}

func TestSaveAndLoadRootCA(t *testing.T) {
	now := testTime()
	spec := testSpec(t)
	ca := newTestCA(t, spec, now)

	dir := filepath.Join(t.TempDir(), "pki-ca")
	require.NoError(t, SaveRootCA(dir, ca))

	certPath := filepath.Join(dir, CACertFilename)
	keyPath := filepath.Join(dir, CAKeyFilename)

	certStat, err := os.Stat(certPath)
	require.NoError(t, err)
	assert.Equal(t, CertFileMode, certStat.Mode().Perm())

	keyStat, err := os.Stat(keyPath)
	require.NoError(t, err)
	assert.Equal(t, CAKeyFileMode, keyStat.Mode().Perm())

	loadedCert, loadedCertPEM, err := LoadCACert(certPath)
	require.NoError(t, err)
	assert.Equal(t, ca.Cert.Raw, loadedCert.Raw)
	assert.Equal(t, ca.CertPEM, loadedCertPEM)

	loadedCA, err := LoadRootCA(certPath, keyPath)
	require.NoError(t, err)
	assert.Equal(t, ca.Cert.Raw, loadedCA.Cert.Raw)
	assert.True(t, ca.Key.Equal(loadedCA.Key))

	t.Run("SaveRootCA refuses overwrite by default and SaveRootCAWithForce overwrites", func(t *testing.T) {
		ca2 := newTestCA(t, spec, now)
		err := SaveRootCA(dir, ca2)
		require.ErrorIs(t, err, ErrRootCAExists)

		// Original CA remains intact after refused overwrite.
		stillOriginal, err := LoadRootCA(certPath, keyPath)
		require.NoError(t, err)
		assert.Equal(t, ca.Cert.Raw, stillOriginal.Cert.Raw)

		// Partial existing file (only ca.crt or only ca.key) also triggers ErrRootCAExists.
		partialCertDir := filepath.Join(t.TempDir(), "partial-crt")
		require.NoError(t, os.MkdirAll(partialCertDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(partialCertDir, CACertFilename), ca.CertPEM, 0o600))
		require.ErrorIs(t, SaveRootCA(partialCertDir, ca2), ErrRootCAExists)

		partialKeyDir := filepath.Join(t.TempDir(), "partial-key")
		require.NoError(t, os.MkdirAll(partialKeyDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(partialKeyDir, CAKeyFilename), ca.KeyPEM, 0o400))
		require.ErrorIs(t, SaveRootCA(partialKeyDir, ca2), ErrRootCAExists)

		// Explicit force=true atomically replaces existing 0400 key and 0644 cert.
		require.NoError(t, SaveRootCAWithForce(dir, ca2, true))
		reloaded, err := LoadRootCA(certPath, keyPath)
		require.NoError(t, err)
		assert.Equal(t, ca2.Cert.Raw, reloaded.Cert.Raw)

		// Restore original ca for subsequent custody subtests.
		require.NoError(t, SaveRootCAWithForce(dir, ca, true))
	})

	t.Run("SEC1 EC PRIVATE KEY format loads cleanly", func(t *testing.T) {
		sec1Dir := t.TempDir()
		sec1DER, err := x509.MarshalECPrivateKey(ca.Key)
		require.NoError(t, err)
		sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})
		cPath := filepath.Join(sec1Dir, "ca.crt")
		kPath := filepath.Join(sec1Dir, "ca.key")
		require.NoError(t, os.WriteFile(cPath, ca.CertPEM, 0o600))
		require.NoError(t, os.WriteFile(kPath, sec1PEM, 0o400))

		loaded, err := LoadRootCA(cPath, kPath)
		require.NoError(t, err)
		assert.True(t, ca.Key.Equal(loaded.Key))
	})

	t.Run("custody and error rejections", func(t *testing.T) {
		otherCA := newTestCA(t, spec, now)
		workDir := t.TempDir()

		// Symlink directory (with and without trailing slash) rejected by SaveRootCA and SaveLeaf.
		realDir := filepath.Join(workDir, "real")
		require.NoError(t, os.MkdirAll(realDir, 0o750))
		symDir := filepath.Join(workDir, "symdir")
		require.NoError(t, os.Symlink(realDir, symDir))
		require.Error(t, SaveRootCA(symDir, ca))
		require.Error(t, SaveRootCA(symDir+"/", ca))
		require.Error(t, SaveRootCAWithForce(symDir+"/", ca, true))
		leaf, leafErr := IssueServerLeaf(spec, ca, "svc.cluster.internal", DefaultLeafValidity, now)
		require.NoError(t, leafErr)
		require.Error(t, SaveLeaf(symDir+"/", "svc", leaf))
		entries, readDirErr := os.ReadDir(realDir)
		require.NoError(t, readDirErr)
		assert.Empty(t, entries, "symlink target directory must remain untouched")

		// Leaf certificate rejected by SaveRootCAWithForce.
		require.Error(t, SaveRootCAWithForce(filepath.Join(workDir, "leaf-as-ca"), &RootCA{
			CertPEM: leaf.CertPEM,
			KeyPEM:  leaf.KeyPEM,
		}, true))

		// Symlink destination file rejected by both SaveRootCA and SaveRootCAWithForce.
		targetDir := filepath.Join(workDir, "symfile")
		require.NoError(t, os.MkdirAll(targetDir, 0o750))
		require.NoError(t, os.Symlink(certPath, filepath.Join(targetDir, CAKeyFilename)))
		require.Error(t, SaveRootCA(targetDir, ca))
		require.Error(t, SaveRootCAWithForce(targetDir, ca, true))

		// Group/world-writable directory rejected by ensureSafeDir / SaveRootCA.
		writableDir := filepath.Join(workDir, "writable-dir")
		//nolint:gosec // Intentionally creating group-writable dir to verify directory custody rejection.
		require.NoError(t, os.MkdirAll(writableDir, 0o775))
		//nolint:gosec // Intentionally setting group-writable permissions to override process umask.
		require.NoError(t, os.Chmod(writableDir, 0o775))
		require.Error(t, SaveRootCA(writableDir, ca))

		// Symlink rejected by LoadCACert and LoadRootCA (O_NOFOLLOW).
		symCert := filepath.Join(workDir, "sym.crt")
		symKey := filepath.Join(workDir, "sym.key")
		require.NoError(t, os.Symlink(certPath, symCert))
		require.NoError(t, os.Symlink(keyPath, symKey))
		_, _, err := LoadCACert(symCert)
		require.Error(t, err)
		_, err = LoadRootCA(certPath, symKey)
		require.Error(t, err)

		// Permissive private key modes rejected.
		for _, mode := range []os.FileMode{0o640, 0o644, 0o604, 0o700} {
			badKeyPath := filepath.Join(workDir, "bad-"+mode.String()+".key")
			require.NoError(t, os.WriteFile(badKeyPath, ca.KeyPEM, mode))
			require.NoError(t, os.Chmod(badKeyPath, mode))
			_, err := LoadRootCA(certPath, badKeyPath)
			require.Error(t, err, "expected mode %04o to be rejected", mode)
		}

		// World/group-writable cert rejected.
		writableCert := filepath.Join(workDir, "writable.crt")
		//nolint:gosec // Intentionally creating group-writable cert file to verify custody rejection.
		require.NoError(t, os.WriteFile(writableCert, ca.CertPEM, 0o664))
		//nolint:gosec // Intentionally setting group-writable permissions to override process umask.
		require.NoError(t, os.Chmod(writableCert, 0o664))
		_, _, err = LoadCACert(writableCert)
		require.Error(t, err)

		// Mismatched cert/key rejected.
		otherKeyPath := filepath.Join(workDir, "other.key")
		require.NoError(t, os.WriteFile(otherKeyPath, otherCA.KeyPEM, 0o400))
		_, err = LoadRootCA(certPath, otherKeyPath)
		require.Error(t, err)
		require.Error(t, SaveRootCA(filepath.Join(workDir, "mismatch"), &RootCA{
			CertPEM: ca.CertPEM,
			KeyPEM:  otherCA.KeyPEM,
		}))

		// Non-P256 key (P-384 and Ed25519) rejected.
		p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		p384DER, err := x509.MarshalPKCS8PrivateKey(p384Key)
		require.NoError(t, err)
		p384Path := filepath.Join(workDir, "p384.key")
		require.NoError(t, os.WriteFile(p384Path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p384DER}), 0o400))
		_, err = LoadRootCA(certPath, p384Path)
		require.Error(t, err)

		_, edPriv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		edDER, err := x509.MarshalPKCS8PrivateKey(edPriv)
		require.NoError(t, err)
		edPath := filepath.Join(workDir, "ed.key")
		require.NoError(t, os.WriteFile(edPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER}), 0o400))
		_, err = LoadRootCA(certPath, edPath)
		require.Error(t, err)

		// Nil CA, empty dir, directory as file, empty path, oversized file.
		require.Error(t, SaveRootCA(workDir, nil))
		require.Error(t, SaveRootCA("", ca))
		_, _, err = LoadCACert(workDir)
		require.Error(t, err)
		_, _, err = LoadCACert("")
		require.Error(t, err)

		oversized := filepath.Join(workDir, "huge.crt")
		require.NoError(t, os.WriteFile(oversized, bytes.Repeat([]byte("A"), maxPEMBytes+16), 0o600))
		_, _, err = LoadCACert(oversized)
		assert.Error(t, err)
	})

	t.Run("file and directory UID/GID custody checks", func(t *testing.T) {
		custodyCases := []struct {
			name       string
			path       string
			mode       os.FileMode
			uid        uint32
			gid        uint32
			euid       int
			privateKey bool
			wantErr    bool
		}{
			{name: "root key owned by root:wheel", path: "/var/db/berth/ca.key", mode: 0o400, uid: 0, gid: 0, euid: 0, privateKey: true, wantErr: false},
			{name: "root key owned by non-root uid", path: "/var/db/berth/ca.key", mode: 0o400, uid: 501, gid: 0, euid: 0, privateKey: true, wantErr: true},
			{name: "root key owned by non-zero gid", path: "/var/db/berth/ca.key", mode: 0o400, uid: 0, gid: 20, euid: 0, privateKey: true, wantErr: true},
			{name: "root cert owned by root:wheel", path: "/var/db/berth/ca.crt", mode: 0o644, uid: 0, gid: 0, euid: 0, privateKey: false, wantErr: false},
			{name: "root cert owned by non-root uid", path: "/var/db/berth/ca.crt", mode: 0o644, uid: 501, gid: 0, euid: 0, privateKey: false, wantErr: true},
			{name: "user cert owned by root allowed", path: "/tmp/ca.crt", mode: 0o644, uid: 0, gid: 0, euid: 501, privateKey: false, wantErr: false},
			{name: "user key owned by current user allowed", path: "/tmp/ca.key", mode: 0o400, uid: 501, gid: 20, euid: 501, privateKey: true, wantErr: false},
			{name: "user key owned by another user rejected", path: "/tmp/ca.key", mode: 0o400, uid: 502, gid: 20, euid: 501, privateKey: true, wantErr: true},
		}
		for _, tc := range custodyCases {
			t.Run(tc.name, func(t *testing.T) {
				err := validateFileCustody(tc.path, tc.mode, tc.uid, tc.gid, tc.euid, tc.privateKey)
				if tc.wantErr {
					assert.Error(t, err)
					return
				}
				assert.NoError(t, err)
			})
		}

		dirCases := []struct {
			name    string
			mode    os.FileMode
			uid     uint32
			euid    int
			wantErr bool
		}{
			{name: "root-owned 0750 dir as root", mode: 0o750, uid: 0, euid: 0, wantErr: false},
			{name: "root-owned 0750 dir as user", mode: 0o750, uid: 0, euid: 501, wantErr: false},
			{name: "user-owned 0700 dir as user", mode: 0o700, uid: 501, euid: 501, wantErr: false},
			{name: "other-user 0750 dir rejected", mode: 0o750, uid: 502, euid: 501, wantErr: true},
			{name: "user-owned 0750 dir as root rejected", mode: 0o750, uid: 501, euid: 0, wantErr: true},
			{name: "group-writable 0770 dir rejected", mode: 0o770, uid: 501, euid: 501, wantErr: true},
			{name: "world-writable 0777 dir rejected", mode: 0o777, uid: 0, euid: 0, wantErr: true},
		}
		for _, tc := range dirCases {
			t.Run(tc.name, func(t *testing.T) {
				err := validateDirCustody("/var/db/berth/pki", tc.mode, tc.uid, tc.euid)
				if tc.wantErr {
					assert.Error(t, err)
					return
				}
				assert.NoError(t, err)
			})
		}
	})
}

func TestIssueServerLeafAndVerify(t *testing.T) {
	now := testTime()
	spec := testSpec(t)
	ca := newTestCA(t, spec, now)

	t.Run("valid DNS-only server leaf", func(t *testing.T) {
		longDNS := strings.Repeat("a", 30) + "." + strings.Repeat("b", 30) + ".cluster.internal"
		for _, tc := range []struct {
			name       string
			dns        string
			validity   time.Duration
			wantCN     string
			wantBefore time.Time
			wantAfter  time.Time
		}{
			{
				name:       "standard 1y leaf",
				dns:        "svc.cluster.internal",
				validity:   DefaultLeafValidity,
				wantCN:     "svc.cluster.internal",
				wantBefore: now.Add(-ClockSkewBackdate),
				wantAfter:  now.Add(DefaultLeafValidity),
			},
			{
				name:       "nested subdomain max 397d",
				dns:        "edge.gw.cluster.internal",
				validity:   MaxLeafValidity,
				wantCN:     "edge.gw.cluster.internal",
				wantBefore: now.Add(-ClockSkewBackdate),
				wantAfter:  now.Add(-ClockSkewBackdate).Add(MaxLeafValidity),
			},
			{
				name:       "minimum 1s validity",
				dns:        "short.cluster.internal",
				validity:   time.Second,
				wantCN:     "short.cluster.internal",
				wantBefore: now.Add(-ClockSkewBackdate),
				wantAfter:  now.Add(time.Second),
			},
			{
				name:       "FQDN over 64 chars omits CN while preserving SAN",
				dns:        longDNS,
				validity:   DefaultLeafValidity,
				wantCN:     "",
				wantBefore: now.Add(-ClockSkewBackdate),
				wantAfter:  now.Add(DefaultLeafValidity),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				leaf, err := IssueServerLeaf(spec, ca, tc.dns, tc.validity, now)
				require.NoError(t, err)
				require.NotNil(t, leaf)

				assert.Equal(t, elliptic.P256(), leaf.Key.Curve)
				assert.False(t, leaf.Cert.IsCA)
				assert.Equal(t, x509.KeyUsageDigitalSignature, leaf.Cert.KeyUsage)
				assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, leaf.Cert.ExtKeyUsage)
				assert.Equal(t, tc.wantCN, leaf.Cert.Subject.CommonName)
				assert.Equal(t, []string{tc.dns}, leaf.Cert.DNSNames)
				assert.Empty(t, leaf.Cert.IPAddresses)
				assert.Equal(t, tc.wantBefore, leaf.Cert.NotBefore)
				assert.Equal(t, tc.wantAfter, leaf.Cert.NotAfter)
				assert.LessOrEqual(t, leaf.Cert.NotAfter.Sub(leaf.Cert.NotBefore), MaxLeafValidity)

				require.NoError(t, VerifyServerLeaf(spec, ca.CertPEM, leaf.CertPEM, tc.dns, now))
				require.NoError(t, VerifyPEMChain(spec, ca.CertPEM, leaf.CertPEM, now))

				info, err := InspectPEM(leaf.CertPEM, now)
				require.NoError(t, err)
				assert.False(t, info.IsCA)
				assert.Equal(t, -1, info.PathLen)
				assert.Equal(t, []string{tc.dns}, info.DNSNames)
				assert.Empty(t, info.IPAddresses)

				expiredInfo, err := InspectPEM(leaf.CertPEM, tc.wantAfter.Add(time.Hour))
				require.NoError(t, err)
				assert.Negative(t, expiredInfo.DaysRemaining)
			})
		}
	})

	t.Run("leaf NotBefore backdate clamps to CA NotBefore", func(t *testing.T) {
		issueAt := now.Add(-2 * time.Minute)
		leaf, err := IssueServerLeaf(spec, ca, "clamped.cluster.internal", DefaultLeafValidity, issueAt)
		require.NoError(t, err)
		assert.Equal(t, ca.Cert.NotBefore, leaf.Cert.NotBefore)
		assert.Equal(t, issueAt.Add(DefaultLeafValidity), leaf.Cert.NotAfter)
		assert.NoError(t, VerifyServerLeaf(spec, ca.CertPEM, leaf.CertPEM, "clamped.cluster.internal", issueAt))
	})

	t.Run("InspectPEM captures IP SANs on external certs", func(t *testing.T) {
		leafKey := newECDSAP256Key(t)
		tmpl := baseLeafTemplate(t, ca, &leafKey.PublicKey, "ip.cluster.internal", now)
		tmpl.IPAddresses = []net.IP{net.IPv4(10, 99, 1, 10)}
		pemBytes := buildCustomCertPEM(t, tmpl, ca.Cert, &leafKey.PublicKey, ca.Key)

		info, err := InspectPEM(pemBytes, now)
		require.NoError(t, err)
		assert.Equal(t, []string{"10.99.1.10"}, info.IPAddresses)
		assert.Equal(t, []string{"ip.cluster.internal"}, info.DNSNames)
	})

	t.Run("IssueServerLeaf negative inputs", func(t *testing.T) {
		otherCA := newTestCA(t, spec, now)
		cases := []struct {
			name     string
			spec     *config.ClusterSpec
			ca       *RootCA
			dns      string
			validity time.Duration
			at       time.Time
		}{
			{name: "nil spec", spec: nil, ca: ca, dns: "svc.cluster.internal", validity: DefaultLeafValidity, at: now},
			{name: "nil CA", spec: spec, ca: nil, dns: "svc.cluster.internal", validity: DefaultLeafValidity, at: now},
			{name: "mismatched CA key", spec: spec, ca: &RootCA{Cert: ca.Cert, Key: otherCA.Key}, dns: "svc.cluster.internal", validity: DefaultLeafValidity, at: now},
			{name: "mismatched CA CertPEM", spec: spec, ca: &RootCA{Cert: ca.Cert, Key: ca.Key, CertPEM: otherCA.CertPEM}, dns: "svc.cluster.internal", validity: DefaultLeafValidity, at: now},
			{name: "invalid CA CertPEM", spec: spec, ca: &RootCA{Cert: ca.Cert, Key: ca.Key, CertPEM: []byte("bad")}, dns: "svc.cluster.internal", validity: DefaultLeafValidity, at: now},
			{name: "zero validity", spec: spec, ca: ca, dns: "svc.cluster.internal", validity: 0, at: now},
			{name: "sub-second validity", spec: spec, ca: ca, dns: "svc.cluster.internal", validity: 500 * time.Millisecond, at: now},
			{name: "negative validity", spec: spec, ca: ca, dns: "svc.cluster.internal", validity: -time.Hour, at: now},
			{name: "validity over 397d", spec: spec, ca: ca, dns: "svc.cluster.internal", validity: MaxLeafValidity + time.Second, at: now},
			{name: "leaf outlives CA", spec: spec, ca: ca, dns: "svc.cluster.internal", validity: DefaultLeafValidity, at: ca.Cert.NotAfter.Add(-24 * time.Hour)},
			{name: "CA expired", spec: spec, ca: ca, dns: "svc.cluster.internal", validity: 24 * time.Hour, at: ca.Cert.NotAfter.Add(time.Hour)},
			{name: "empty dnsName", spec: spec, ca: ca, dns: "", validity: DefaultLeafValidity, at: now},
			{name: "bare private domain", spec: spec, ca: ca, dns: "cluster.internal", validity: DefaultLeafValidity, at: now},
			{name: "dot-boundary attack", spec: spec, ca: ca, dns: "evilcluster.internal", validity: DefaultLeafValidity, at: now},
			{name: "wildcard SAN", spec: spec, ca: ca, dns: "*.cluster.internal", validity: DefaultLeafValidity, at: now},
			{name: "IP literal", spec: spec, ca: ca, dns: "10.99.1.10", validity: DefaultLeafValidity, at: now},
			{name: "uppercase DNS", spec: spec, ca: ca, dns: "SVC.cluster.internal", validity: DefaultLeafValidity, at: now},
			{name: "control character", spec: spec, ca: ca, dns: "svc\x01.cluster.internal", validity: DefaultLeafValidity, at: now},
			{name: "whitespace", spec: spec, ca: ca, dns: "svc .cluster.internal", validity: DefaultLeafValidity, at: now},
			{name: "trailing dot", spec: spec, ca: ca, dns: "svc.cluster.internal.", validity: DefaultLeafValidity, at: now},
			{name: "other domain", spec: spec, ca: ca, dns: "svc.example.test", validity: DefaultLeafValidity, at: now},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := IssueServerLeaf(tc.spec, tc.ca, tc.dns, tc.validity, tc.at)
				assert.Error(t, err)
			})
		}
	})
}

func TestSaveLeafAndRenderTLSSecretYAML(t *testing.T) {
	now := testTime()
	spec := testSpec(t)
	ca := newTestCA(t, spec, now)
	leaf, err := IssueServerLeaf(spec, ca, "gateway.cluster.internal", DefaultLeafValidity, now)
	require.NoError(t, err)

	dir := filepath.Join(t.TempDir(), "leaves")
	require.NoError(t, SaveLeaf(dir, "gateway.cluster.internal", leaf))

	certInfo, err := os.Stat(filepath.Join(dir, "gateway.cluster.internal.crt"))
	require.NoError(t, err)
	assert.Equal(t, CertFileMode, certInfo.Mode().Perm())

	keyInfo, err := os.Stat(filepath.Join(dir, "gateway.cluster.internal.key"))
	require.NoError(t, err)
	assert.Equal(t, LeafKeyFileMode, keyInfo.Mode().Perm())

	secretYAML, err := RenderTLSSecretYAML("edge-ns", "edge-gw.tls", leaf)
	require.NoError(t, err)

	var doc struct {
		APIVersion string `yaml:"apiVersion"`
		Kind       string `yaml:"kind"`
		Metadata   struct {
			Name      string `yaml:"name"`
			Namespace string `yaml:"namespace"`
		} `yaml:"metadata"`
		Type string            `yaml:"type"`
		Data map[string]string `yaml:"data"`
	}
	require.NoError(t, yaml.Unmarshal(secretYAML, &doc))
	assert.Equal(t, "v1", doc.APIVersion)
	assert.Equal(t, "Secret", doc.Kind)
	assert.Equal(t, "edge-gw.tls", doc.Metadata.Name)
	assert.Equal(t, "edge-ns", doc.Metadata.Namespace)
	assert.Equal(t, "kubernetes.io/tls", doc.Type)

	decodedCert, err := base64.StdEncoding.DecodeString(doc.Data["tls.crt"])
	require.NoError(t, err)
	decodedKey, err := base64.StdEncoding.DecodeString(doc.Data["tls.key"])
	require.NoError(t, err)
	assert.Equal(t, leaf.CertPEM, decodedCert)
	assert.Equal(t, leaf.KeyPEM, decodedKey)
	require.NoError(t, VerifyServerLeaf(spec, ca.CertPEM, decodedCert, "gateway.cluster.internal", now))

	t.Run("SaveLeaf negative cases", func(t *testing.T) {
		// Saving a leaf named "ca" must fail and leave existing Root CA intact.
		caDir := filepath.Join(t.TempDir(), "ca-guard")
		require.NoError(t, SaveRootCA(caDir, ca))
		require.Error(t, SaveLeaf(caDir, "ca", leaf))
		reloadedCA, err := LoadRootCA(filepath.Join(caDir, CACertFilename), filepath.Join(caDir, CAKeyFilename))
		require.NoError(t, err)
		assert.Equal(t, ca.Cert.Raw, reloadedCA.Cert.Raw)

		require.Error(t, SaveLeaf(dir, "../escape", leaf))
		require.Error(t, SaveLeaf(dir, "a/b", leaf))
		require.Error(t, SaveLeaf(dir, "", leaf))
		require.Error(t, SaveLeaf(dir, "UpperCase", leaf))
		require.Error(t, SaveLeaf(dir, "valid", nil))
		require.Error(t, SaveLeaf("", "valid", leaf))
		require.Error(t, SaveLeaf(dir, "valid", &LeafCert{CertPEM: ca.CertPEM, KeyPEM: ca.KeyPEM}))
		assert.Error(t, SaveLeaf(dir, "valid", &LeafCert{CertPEM: leaf.CertPEM, KeyPEM: ca.KeyPEM}))
	})

	t.Run("RenderTLSSecretYAML quotes YAML keywords and numeric names as strings", func(t *testing.T) {
		for _, tc := range []struct {
			namespace  string
			secretName string
		}{
			{namespace: "true", secretName: "null"},
			{namespace: "no", secretName: "1234"},
			{namespace: "yes", secretName: "false"},
			{namespace: "on", secretName: "off"},
		} {
			t.Run(tc.namespace+"/"+tc.secretName, func(t *testing.T) {
				raw, err := RenderTLSSecretYAML(tc.namespace, tc.secretName, leaf)
				require.NoError(t, err)

				var generic map[string]any
				require.NoError(t, yaml.Unmarshal(raw, &generic))
				meta, ok := generic["metadata"].(map[string]any)
				require.True(t, ok)
				nameVal, ok := meta["name"].(string)
				require.True(t, ok, "expected metadata.name to decode as string, got %T", meta["name"])
				nsVal, ok := meta["namespace"].(string)
				require.True(t, ok, "expected metadata.namespace to decode as string, got %T", meta["namespace"])
				assert.Equal(t, tc.secretName, nameVal)
				assert.Equal(t, tc.namespace, nsVal)
			})
		}
	})

	t.Run("RenderTLSSecretYAML negative cases", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			namespace  string
			secretName string
			leaf       *LeafCert
		}{
			{name: "empty namespace", namespace: "", secretName: "edge-tls", leaf: leaf},
			{name: "dotted namespace", namespace: "bad.ns", secretName: "edge-tls", leaf: leaf},
			{name: "uppercase namespace", namespace: "BadNS", secretName: "edge-tls", leaf: leaf},
			{name: "newline namespace", namespace: "ns\nevil", secretName: "edge-tls", leaf: leaf},
			{name: "empty secretName", namespace: "edge-ns", secretName: "", leaf: leaf},
			{name: "invalid secretName", namespace: "edge-ns", secretName: "Bad_Secret", leaf: leaf},
			{name: "nil leaf", namespace: "edge-ns", secretName: "edge-tls", leaf: nil},
			{name: "mismatched leaf pair", namespace: "edge-ns", secretName: "edge-tls", leaf: &LeafCert{CertPEM: leaf.CertPEM, KeyPEM: ca.KeyPEM}},
			{name: "CA cert rejected from TLS Secret", namespace: "edge-ns", secretName: "edge-tls", leaf: &LeafCert{CertPEM: ca.CertPEM, KeyPEM: ca.KeyPEM}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := RenderTLSSecretYAML(tc.namespace, tc.secretName, tc.leaf)
				assert.Error(t, err)
			})
		}
	})
}

func TestMatchesDomainBoundary(t *testing.T) {
	cases := []struct {
		name   string
		dns    string
		domain string
		want   bool
	}{
		{name: "direct subdomain", dns: "svc.cluster.internal", domain: "cluster.internal", want: true},
		{name: "nested subdomain", dns: "a.b.cluster.internal", domain: "cluster.internal", want: true},
		{name: "exact domain match", dns: "cluster.internal", domain: "cluster.internal", want: true},
		{name: "case insensitive match", dns: "SVC.Cluster.Internal", domain: "cluster.internal", want: true},
		{name: "leading dot constraint matches child", dns: "svc.cluster.internal", domain: ".cluster.internal", want: true},
		{name: "leading dot constraint rejects apex", dns: "cluster.internal", domain: ".cluster.internal", want: false},
		{name: "dot-boundary attack rejected", dns: "evilcluster.internal", domain: "cluster.internal", want: false},
		{name: "suffix prefix attack rejected", dns: "cluster.internal.evil", domain: "cluster.internal", want: false},
		{name: "wildcard rejected", dns: "*.cluster.internal", domain: "cluster.internal", want: false},
		{name: "leading dot host rejected", dns: ".cluster.internal", domain: "cluster.internal", want: false},
		{name: "trailing dot host rejected", dns: "svc.cluster.internal.", domain: "cluster.internal", want: false},
		{name: "double dot rejected", dns: "svc..cluster.internal", domain: "cluster.internal", want: false},
		{name: "IPv4 literal rejected", dns: "10.99.1.10", domain: "1.10", want: false},
		{name: "empty host", dns: "", domain: "cluster.internal", want: false},
		{name: "empty domain", dns: "svc.cluster.internal", domain: "", want: false},
		{name: "invalid domain", dns: "svc.cluster.internal", domain: ".bad..domain", want: false},
		{name: "invalid constraint without dot", dns: "svc.cluster.internal", domain: "bad_domain", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, MatchesDomainBoundary(tc.dns, tc.domain))
		})
	}
}

func TestPEMSmugglingRejection(t *testing.T) {
	now := testTime()
	spec := testSpec(t)
	ca := newTestCA(t, spec, now)
	ca2 := newTestCA(t, spec, now)
	leaf, err := IssueServerLeaf(spec, ca, "svc.cluster.internal", DefaultLeafValidity, now)
	require.NoError(t, err)

	trustedPEM := pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: ca.Cert.Raw})
	x509PEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CERTIFICATE", Bytes: ca.Cert.Raw})
	headerPEM := pem.EncodeToMemory(&pem.Block{
		Type:    "CERTIFICATE",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   ca.Cert.Raw,
	})
	multiCAPEM := append(append([]byte{}, ca.CertPEM...), ca2.CertPEM...)
	leadingGarbage := append([]byte("# comment before pem\n"), ca.CertPEM...)
	trailingGarbage := append(append([]byte{}, ca.CertPEM...), []byte("trailing text\n")...)
	malformedThenValid := append([]byte("-----BEGIN CERTIFICATE-----\nnot-base64\n"), ca.CertPEM...)
	unclosedTrustedPrefix := append([]byte("-----BEGIN TRUSTED CERTIFICATE-----\n"), ca.CertPEM...)
	endTrustedTrailingPrefix := append([]byte("-----END TRUSTED CERTIFICATE----- trailing\n"), ca.CertPEM...)
	trailingOnEndLine := bytes.Replace(ca.CertPEM, []byte("-----END CERTIFICATE-----"), []byte("-----END CERTIFICATE----- trailing"), 1)
	trailingOnBeginLine := bytes.Replace(ca.CertPEM, []byte("-----BEGIN CERTIFICATE-----"), []byte("-----BEGIN CERTIFICATE----- trailing"), 1)

	cases := []struct {
		name string
		pem  []byte
	}{
		{name: "BEGIN TRUSTED CERTIFICATE", pem: trustedPEM},
		{name: "BEGIN X509 CERTIFICATE", pem: x509PEM},
		{name: "PEM headers present", pem: headerPEM},
		{name: "multi-cert CA PEM", pem: multiCAPEM},
		{name: "leading garbage text", pem: leadingGarbage},
		{name: "trailing garbage text", pem: trailingGarbage},
		{name: "malformed BEGIN block followed by valid CERTIFICATE", pem: malformedThenValid},
		{name: "unclosed BEGIN TRUSTED CERTIFICATE prefixing valid CERTIFICATE", pem: unclosedTrustedPrefix},
		{name: "END TRUSTED CERTIFICATE trailing prefixing valid CERTIFICATE", pem: endTrustedTrailingPrefix},
		{name: "trailing text on END CERTIFICATE line", pem: trailingOnEndLine},
		{name: "trailing text on BEGIN CERTIFICATE line", pem: trailingOnBeginLine},
		{name: "single line without newline", pem: []byte("-----BEGIN CERTIFICATE----------END CERTIFICATE-----")},
		{name: "empty PEM", pem: nil},
		{name: "malformed PEM", pem: []byte("-----BEGIN CERTIFICATE-----\nnot-base64\n")},
		{name: "oversized PEM", pem: bytes.Repeat([]byte("A"), maxPEMBytes+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Error(t, VerifyRootCA(spec, tc.pem, now))
			require.Error(t, VerifyServerLeaf(spec, tc.pem, leaf.CertPEM, "svc.cluster.internal", now))
			require.Error(t, VerifyServerLeaf(spec, ca.CertPEM, tc.pem, "svc.cluster.internal", now))
			require.Error(t, VerifyPEMChain(spec, tc.pem, leaf.CertPEM, now))
			_, err := InspectPEM(tc.pem, now)
			assert.Error(t, err)
		})
	}
}

func TestVerifyRootCADERNegatives(t *testing.T) {
	now := testTime()
	spec := testSpec(t)

	validDNS := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("cluster.internal")}
	validIP := asn1.RawValue{
		Class: asn1.ClassContextSpecific,
		Tag:   7,
		Bytes: []byte{10, 99, 1, 0, 255, 255, 255, 0},
	}

	makeSubtree := func(base asn1.RawValue, extra ...asn1.RawValue) asn1.RawValue {
		var body []byte
		body = append(body, mustMarshalASN1(t, base)...)
		for _, e := range extra {
			body = append(body, mustMarshalASN1(t, e)...)
		}
		return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body}
	}
	makeNCValue := func(permitted []asn1.RawValue, excluded []asn1.RawValue) []byte {
		var seqBody []byte
		if len(permitted) > 0 {
			var pBody []byte
			for _, s := range permitted {
				pBody = append(pBody, mustMarshalASN1(t, s)...)
			}
			seqBody = append(seqBody, mustMarshalASN1(t, asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        0,
				IsCompound: true,
				Bytes:      pBody,
			})...)
		}
		if len(excluded) > 0 {
			var eBody []byte
			for _, s := range excluded {
				eBody = append(eBody, mustMarshalASN1(t, s)...)
			}
			seqBody = append(seqBody, mustMarshalASN1(t, asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        1,
				IsCompound: true,
				Bytes:      eBody,
			})...)
		}
		return mustMarshalASN1(t, asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagSequence,
			IsCompound: true,
			Bytes:      seqBody,
		})
	}

	cases := []struct {
		name    string
		buildCA func(t *testing.T) []byte
		at      time.Time
		wantSub string
	}{
		{
			name: "non-critical BasicConstraints",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.BasicConstraintsValid = false
				tmpl.IsCA = false
				bcVal := mustMarshalASN1(t, struct {
					IsCA       bool
					MaxPathLen int
				}{IsCA: true, MaxPathLen: 0})
				tmpl.ExtraExtensions = []pkix.Extension{{Id: oidExtBasicConstraints, Critical: false, Value: bcVal}}
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "critical",
		},
		{
			name: "missing pathlen constraint",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.MaxPathLen = -1
				tmpl.MaxPathLenZero = false
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "pathlen:0",
		},
		{
			name: "pathlen greater than zero",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.MaxPathLen = 1
				tmpl.MaxPathLenZero = false
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "pathlen:0",
		},
		{
			name: "non-critical NameConstraints",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.PermittedDNSDomainsCritical = false
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "critical",
		},
		{
			name: "missing NameConstraints",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.PermittedDNSDomains = nil
				tmpl.PermittedIPRanges = nil
				tmpl.PermittedDNSDomainsCritical = false
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "missing NameConstraints",
		},
		{
			name: "excludedSubtrees present",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.ExcludedDNSDomains = []string{"bad.cluster.internal"}
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "excludedSubtrees",
		},
		{
			name: "unsupported subtree tag rfc822Name",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.PermittedDNSDomains = nil
				tmpl.PermittedIPRanges = nil
				tmpl.PermittedDNSDomainsCritical = false
				rfc822 := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: []byte("cluster.internal")}
				nc := makeNCValue([]asn1.RawValue{makeSubtree(validDNS), makeSubtree(validIP), makeSubtree(rfc822)}, nil)
				tmpl.ExtraExtensions = []pkix.Extension{{Id: oidExtNameConstraints, Critical: true, Value: nc}}
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "unsupported GeneralName tag [1]",
		},
		{
			name: "unsupported subtree tag URI",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.PermittedDNSDomains = nil
				tmpl.PermittedIPRanges = nil
				tmpl.PermittedDNSDomainsCritical = false
				uri := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte("https://cluster.internal")}
				nc := makeNCValue([]asn1.RawValue{makeSubtree(validDNS), makeSubtree(validIP), makeSubtree(uri)}, nil)
				tmpl.ExtraExtensions = []pkix.Extension{{Id: oidExtNameConstraints, Critical: true, Value: nc}}
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "unsupported GeneralName tag [6]",
		},
		{
			name: "GeneralSubtree with minimum distance field",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.PermittedDNSDomains = nil
				tmpl.PermittedIPRanges = nil
				tmpl.PermittedDNSDomainsCritical = false
				minField := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: []byte{0x01}}
				nc := makeNCValue([]asn1.RawValue{makeSubtree(validDNS, minField), makeSubtree(validIP)}, nil)
				tmpl.ExtraExtensions = []pkix.Extension{{Id: oidExtNameConstraints, Critical: true, Value: nc}}
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "minimum or maximum",
		},
		{
			name: "wrong permitted DNS domain",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.PermittedDNSDomains = []string{"other.internal"}
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "permitted DNS subtrees",
		},
		{
			name: "wrong permitted IP range",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.PermittedIPRanges = []*net.IPNet{
					{IP: net.IPv4(10, 99, 2, 0).To4(), Mask: net.CIDRMask(24, 32)},
				}
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "unexpected permitted IP range",
		},
		{
			name: "non-contiguous IPv4 mask in NameConstraints",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.PermittedDNSDomains = nil
				tmpl.PermittedIPRanges = nil
				tmpl.PermittedDNSDomainsCritical = false
				badIP := asn1.RawValue{
					Class: asn1.ClassContextSpecific,
					Tag:   7,
					Bytes: []byte{10, 99, 1, 0, 255, 0, 255, 0},
				}
				nc := makeNCValue([]asn1.RawValue{makeSubtree(validDNS), makeSubtree(badIP)}, nil)
				tmpl.ExtraExtensions = []pkix.Extension{{Id: oidExtNameConstraints, Critical: true, Value: nc}}
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "invalid mask",
		},
		{
			name: "Ed25519 Root CA rejected for LibreSSL 2.8.3",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				pub, priv, err := ed25519.GenerateKey(rand.Reader)
				require.NoError(t, err)
				tmpl := baseRootTemplate(t, newECDSAP256Key(t), now)
				tmpl.SignatureAlgorithm = x509.PureEd25519
				return buildCustomCertPEM(t, tmpl, tmpl, pub, priv)
			},
			wantSub: "ECDSA",
		},
		{
			name: "ECDSA P-384 Root CA rejected",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				require.NoError(t, err)
				tmpl := baseRootTemplate(t, newECDSAP256Key(t), now)
				tmpl.SignatureAlgorithm = x509.ECDSAWithSHA384
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "P-256",
		},
		{
			name: "Root CA expired",
			at:   now.Add(DefaultRootValidity + time.Hour),
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				return newTestCA(t, spec, now).CertPEM
			},
			wantSub: "expired",
		},
		{
			name: "Root CA not yet valid",
			at:   now.Add(-time.Hour),
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				return newTestCA(t, spec, now).CertPEM
			},
			wantSub: "not yet valid",
		},
		{
			name: "Root CA empty CommonName",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.Subject.CommonName = ""
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "CommonName",
		},
		{
			name: "Root CA disallowed KeyUsage bits",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "disallowed KeyUsage",
		},
		{
			name: "Root CA missing KeyUsageCertSign",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.KeyUsage = x509.KeyUsageCRLSign
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "KeyUsageCertSign",
		},
		{
			name: "Root CA bad self-signature",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k1 := newECDSAP256Key(t)
				k2 := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k1, now)
				return buildCustomCertPEM(t, tmpl, tmpl, &k1.PublicKey, k2)
			},
			wantSub: "self-signature",
		},
		{
			name: "Root CA issuer differs from subject",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				parent := baseRootTemplate(t, k, now)
				parent.Subject.CommonName = "different-issuer-ca"
				return buildCustomCertPEM(t, tmpl, parent, &k.PublicKey, k)
			},
			wantSub: "issuer does not match subject",
		},
		{
			name: "Root CA unhandled critical extension rejected",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.ExtraExtensions = []pkix.Extension{
					{Id: asn1.ObjectIdentifier{1, 2, 840, 113549, 99, 9}, Critical: true, Value: []byte{0x05, 0x00}},
				}
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "unhandled critical extensions",
		},
		{
			name: "Root CA CommonName exceeding 64 chars rejected",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				tmpl.Subject.CommonName = strings.Repeat("c", 65)
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "limit of 64",
		},
		{
			name: "duplicate extension OID rejected",
			at:   now,
			buildCA: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseRootTemplate(t, k, now)
				oid := asn1.ObjectIdentifier{1, 2, 840, 113549, 99, 1}
				tmpl.ExtraExtensions = []pkix.Extension{
					{Id: oid, Value: []byte{0x05, 0x00}},
					{Id: oid, Value: []byte{0x05, 0x00}},
				}
				return buildCustomCertPEM(t, tmpl, tmpl, &k.PublicKey, k)
			},
			wantSub: "duplicate extension",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyRootCA(spec, tc.buildCA(t), tc.at)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantSub)
		})
	}
}

func TestVerifyServerLeafDERNegatives(t *testing.T) {
	now := testTime()
	spec := testSpec(t)
	ca := newTestCA(t, spec, now)
	wrongCA := newTestCA(t, spec, now)

	cases := []struct {
		name        string
		buildLeaf   func(t *testing.T) []byte
		expectedDNS string
		at          time.Time
		wantSub     string
	}{
		{
			name:        "leaf with IP SAN rejected (LibreSSL 2.8.3 rule)",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.IPAddresses = []net.IP{net.IPv4(10, 99, 1, 10)}
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "iPAddress [7]",
		},
		{
			name:        "leaf with email SAN rejected",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.EmailAddresses = []string{"ops@cluster.internal"}
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "forbidden GeneralName tag [1]",
		},
		{
			name:        "leaf with URI SAN rejected",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				u, err := url.Parse("https://svc.cluster.internal")
				require.NoError(t, err)
				tmpl.URIs = []*url.URL{u}
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "forbidden GeneralName tag [6]",
		},
		{
			name:        "leaf missing SAN extension",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.DNSNames = nil
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "missing SubjectAltName",
		},
		{
			name:        "leaf with dot-boundary attack SAN",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.DNSNames = []string{"svc.cluster.internal", "evilcluster.internal"}
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "evilcluster.internal",
		},
		{
			name:        "leaf with dot-boundary attack CN",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.Subject.CommonName = "evilcluster.internal"
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "CommonName",
		},
		{
			name:        "leaf with empty CN",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.Subject.CommonName = ""
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "CommonName must not be empty",
		},
		{
			name:        "leaf CN not matching any DNS SAN",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.Subject.CommonName = "other.cluster.internal"
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "does not match any leaf DNS SAN",
		},
		{
			name:        "leaf with wildcard SAN",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.DNSNames = []string{"*.cluster.internal"}
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "wildcards",
		},
		{
			name:        "leaf with bare private domain SAN",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.DNSNames = []string{"svc.cluster.internal", "cluster.internal"}
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "dot-boundary subdomain",
		},
		{
			name:        "leaf with IsCA true rejected",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.IsCA = true
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "must not be a CA",
		},
		{
			name:        "leaf with NameConstraints extension rejected",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.PermittedDNSDomains = []string{"cluster.internal"}
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "NameConstraints",
		},
		{
			name:        "leaf lifetime exceeding 397d rejected",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.NotAfter = now.Add(MaxLeafValidity + 24*time.Hour)
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "exceeds maximum",
		},
		{
			name:        "leaf expired",
			expectedDNS: "svc.cluster.internal",
			at:          now.Add(DefaultLeafValidity + time.Hour),
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				leaf, err := IssueServerLeaf(spec, ca, "svc.cluster.internal", DefaultLeafValidity, now)
				require.NoError(t, err)
				return leaf.CertPEM
			},
			wantSub: "expired",
		},
		{
			name:        "leaf not yet valid",
			expectedDNS: "svc.cluster.internal",
			at:          now.Add(time.Hour),
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				leaf, err := IssueServerLeaf(spec, ca, "svc.cluster.internal", DefaultLeafValidity, now.Add(2*time.Hour))
				require.NoError(t, err)
				return leaf.CertPEM
			},
			wantSub: "not yet valid",
		},
		{
			name:        "leaf signed by wrong CA",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				leaf, err := IssueServerLeaf(spec, wrongCA, "svc.cluster.internal", DefaultLeafValidity, now)
				require.NoError(t, err)
				return leaf.CertPEM
			},
			wantSub: "verify server leaf chain",
		},
		{
			name:        "leaf missing ExtKeyUsageServerAuth",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "ExtKeyUsageServerAuth",
		},
		{
			name:        "leaf with ExtKeyUsageAny rejected",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageAny}
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "ExtKeyUsageAny",
		},
		{
			name:        "leaf with KeyUsageCertSign rejected",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "CA KeyUsage",
		},
		{
			name:        "leaf missing KeyUsageDigitalSignature",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.KeyUsage = x509.KeyUsageKeyEncipherment
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "KeyUsageDigitalSignature",
		},
		{
			name:        "leaf with Ed25519 key rejected",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				pub, _, err := ed25519.GenerateKey(rand.Reader)
				require.NoError(t, err)
				tmpl := baseLeafTemplate(t, ca, newECDSAP256Key(t).Public().(*ecdsa.PublicKey), "svc.cluster.internal", now)
				return buildCustomCertPEM(t, tmpl, ca.Cert, pub, ca.Key)
			},
			wantSub: "ECDSA",
		},
		{
			name:        "expectedDNS mismatch",
			expectedDNS: "other.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				leaf, err := IssueServerLeaf(spec, ca, "svc.cluster.internal", DefaultLeafValidity, now)
				require.NoError(t, err)
				return leaf.CertPEM
			},
			wantSub: "expected DNS name",
		},
		{
			name:        "leaf with unhandled critical extension rejected",
			expectedDNS: "svc.cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, "svc.cluster.internal", now)
				tmpl.ExtraExtensions = []pkix.Extension{
					{Id: asn1.ObjectIdentifier{1, 2, 840, 113549, 99, 9}, Critical: true, Value: []byte{0x05, 0x00}},
				}
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "unhandled critical extensions",
		},
		{
			name:        "leaf with CommonName exceeding 64 chars rejected",
			expectedDNS: strings.Repeat("a", 30) + "." + strings.Repeat("b", 30) + ".cluster.internal",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				longDNS := strings.Repeat("a", 30) + "." + strings.Repeat("b", 30) + ".cluster.internal"
				k := newECDSAP256Key(t)
				tmpl := baseLeafTemplate(t, ca, &k.PublicKey, longDNS, now)
				return buildCustomCertPEM(t, tmpl, ca.Cert, &k.PublicKey, ca.Key)
			},
			wantSub: "limit of 64",
		},
		{
			name:        "empty expectedDNS fails closed",
			expectedDNS: "",
			at:          now,
			buildLeaf: func(t *testing.T) []byte {
				t.Helper()
				leaf, err := IssueServerLeaf(spec, ca, "svc.cluster.internal", DefaultLeafValidity, now)
				require.NoError(t, err)
				return leaf.CertPEM
			},
			wantSub: "expected DNS name",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			leafPEM := tc.buildLeaf(t)
			err := VerifyServerLeaf(spec, ca.CertPEM, leafPEM, tc.expectedDNS, tc.at)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantSub)
			if tc.expectedDNS == "svc.cluster.internal" {
				assert.Error(t, VerifyPEMChain(spec, ca.CertPEM, leafPEM, tc.at))
			}
		})
	}

	t.Run("nil and invalid specs rejected by verifiers", func(t *testing.T) {
		leaf, err := IssueServerLeaf(spec, ca, "svc.cluster.internal", DefaultLeafValidity, now)
		require.NoError(t, err)
		require.Error(t, VerifyRootCA(nil, ca.CertPEM, now))
		require.Error(t, VerifyServerLeaf(nil, ca.CertPEM, leaf.CertPEM, "svc.cluster.internal", now))
		require.Error(t, VerifyPEMChain(nil, ca.CertPEM, leaf.CertPEM, now))

		badSpec := testSpec(t)
		badSpec.PKI.PrivateDomain = ""
		require.Error(t, VerifyRootCA(badSpec, ca.CertPEM, now))
		require.Error(t, VerifyServerLeaf(badSpec, ca.CertPEM, leaf.CertPEM, "svc.cluster.internal", now))
		require.Error(t, VerifyPEMChain(badSpec, ca.CertPEM, leaf.CertPEM, now))
		assert.Error(t, VerifyPEMChain(spec, ca.CertPEM, []byte("not-a-cert"), now))
	})
}

func TestMacOSLibreSSLCompatibility(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS LibreSSL empirical compatibility test runs on darwin only")
	}

	now := time.Now().UTC().Add(-time.Minute)
	spec := testSpec(t)
	ca := newTestCA(t, spec, now)
	wrongCA := newTestCA(t, spec, now)
	leaf, err := IssueServerLeaf(spec, ca, "svc.cluster.internal", DefaultLeafValidity, now)
	require.NoError(t, err)

	dir := t.TempDir()
	require.NoError(t, SaveRootCA(dir, ca))
	require.NoError(t, SaveLeaf(dir, "svc", leaf))
	wrongCAPath := filepath.Join(dir, "wrong-ca.crt")
	require.NoError(t, os.WriteFile(wrongCAPath, wrongCA.CertPEM, 0o600))

	caPath := filepath.Join(dir, CACertFilename)
	leafCertPath := filepath.Join(dir, "svc.crt")
	leafKeyPath := filepath.Join(dir, "svc.key")

	t.Run("usr bin openssl verify strict", func(t *testing.T) {
		if _, err := os.Stat("/usr/bin/openssl"); err != nil {
			t.Skip("/usr/bin/openssl not present")
		}
		//nolint:gosec // Constant /usr/bin/openssl with test-controlled temp file paths.
		cmd := exec.CommandContext(t.Context(), "/usr/bin/openssl", "verify", "-x509_strict", "-CAfile", caPath, leafCertPath)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "openssl verify output: %s", string(out))
		assert.Contains(t, string(out), "OK")

		//nolint:gosec // Constant /usr/bin/openssl with test-controlled temp file paths.
		badCmd := exec.CommandContext(t.Context(), "/usr/bin/openssl", "verify", "-x509_strict", "-CAfile", wrongCAPath, leafCertPath)
		badOut, badErr := badCmd.CombinedOutput()
		assert.Error(t, badErr, "expected wrong CA to fail openssl verify: %s", string(badOut))
	})

	t.Run("usr bin python3 LibreSSL 2.8.3 MemoryBIO TLS handshake", func(t *testing.T) {
		if _, err := os.Stat("/usr/bin/python3"); err != nil {
			t.Skip("/usr/bin/python3 not present")
		}

		// Craft a leaf with an IP SAN to confirm LibreSSL 2.8.3 rejects IP SANs
		// under an IP-constrained Root CA, empirically validating our DNS-only rule.
		ipKey := newECDSAP256Key(t)
		ipTmpl := baseLeafTemplate(t, ca, &ipKey.PublicKey, "svc.cluster.internal", now)
		ipTmpl.IPAddresses = []net.IP{net.IPv4(10, 99, 1, 10)}
		ipCertPEM := buildCustomCertPEM(t, ipTmpl, ca.Cert, &ipKey.PublicKey, ca.Key)
		ipKeyPEM, err := encodeECDSAPrivateKeyPEM(ipKey)
		require.NoError(t, err)
		ipCertPath := filepath.Join(dir, "ip-leaf.crt")
		ipKeyPath := filepath.Join(dir, "ip-leaf.key")
		require.NoError(t, os.WriteFile(ipCertPath, ipCertPEM, 0o600))
		require.NoError(t, os.WriteFile(ipKeyPath, ipKeyPEM, 0o600))

		const pyScript = `
import ssl, sys

def handshake(ca_file, cert_file, key_file, server_hostname):
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    cli_ctx = ssl.create_default_context(cafile=ca_file)
    cli_ctx.check_hostname = True
    cli_ctx.verify_mode = ssl.CERT_REQUIRED

    c2s, s2c = ssl.MemoryBIO(), ssl.MemoryBIO()
    cli = cli_ctx.wrap_bio(s2c, c2s, server_side=False, server_hostname=server_hostname)
    srv = srv_ctx.wrap_bio(c2s, s2c, server_side=True)

    c_done = s_done = False
    for _ in range(32):
        if not c_done:
            try:
                cli.do_handshake()
                c_done = True
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                pass
        if not s_done:
            try:
                srv.do_handshake()
                s_done = True
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                pass
        if c_done and s_done:
            return cli.getpeercert()
    raise RuntimeError("handshake did not complete")

mode, ca_file, cert_file, key_file, host = sys.argv[1:6]
if mode == "ok":
    peer = handshake(ca_file, cert_file, key_file, host)
    assert ("DNS", host) in peer["subjectAltName"], peer
    print("HANDSHAKE_OK:" + ssl.OPENSSL_VERSION)
else:
    try:
        handshake(ca_file, cert_file, key_file, host)
    except ssl.SSLError as exc:
        print("EXPECTED_FAIL:" + str(exc))
        sys.exit(0)
    print("UNEXPECTED_PASS")
    sys.exit(1)
`
		runPy := func(args ...string) string {
			t.Helper()
			fullArgs := append([]string{"-I", "-c", pyScript}, args...)
			//nolint:gosec // Constant /usr/bin/python3 and test-controlled temp paths.
			cmd := exec.CommandContext(t.Context(), "/usr/bin/python3", fullArgs...)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "python3 output: %s", string(out))
			return strings.TrimSpace(string(out))
		}

		okOut := runPy("ok", caPath, leafCertPath, leafKeyPath, "svc.cluster.internal")
		assert.Contains(t, okOut, "HANDSHAKE_OK:")

		wrongHostOut := runPy("fail", caPath, leafCertPath, leafKeyPath, "other.cluster.internal")
		assert.Contains(t, wrongHostOut, "EXPECTED_FAIL:")

		wrongCAOut := runPy("fail", wrongCAPath, leafCertPath, leafKeyPath, "svc.cluster.internal")
		assert.Contains(t, wrongCAOut, "EXPECTED_FAIL:")

		if strings.Contains(okOut, "LibreSSL 2.8.3") {
			ipOut := runPy("fail", caPath, ipCertPath, ipKeyPath, "svc.cluster.internal")
			assert.Contains(t, ipOut, "EXPECTED_FAIL:")
		}
	})
}

func TestRawASN1Parsers(t *testing.T) {
	t.Run("parseRawBasicConstraints edge cases", func(t *testing.T) {
		emptySeq := mustMarshalASN1(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true})
		isCA, pl, hasPL, err := parseRawBasicConstraints(emptySeq)
		require.NoError(t, err)
		assert.False(t, isCA)
		assert.Equal(t, -1, pl)
		assert.False(t, hasPL)

		badInputs := []struct {
			name string
			raw  []byte
		}{
			{
				name: "negative pathLen",
				raw: mustMarshalASN1(t, struct {
					IsCA bool
					PL   int
				}{IsCA: true, PL: -1}),
			},
			{
				name: "extra trailing element",
				raw: mustMarshalASN1(t, struct {
					IsCA  bool
					PL    int
					Extra int
				}{IsCA: true, PL: 0, Extra: 9}),
			},
			{
				name: "wrong pathLen type",
				raw: mustMarshalASN1(t, struct {
					IsCA bool
					Bad  string
				}{IsCA: true, Bad: "nope"}),
			},
			{
				name: "non-sequence outer tag",
				raw:  mustMarshalASN1(t, 42),
			},
			{
				name: "truncated ASN.1",
				raw:  []byte{0x30, 0x05},
			},
		}
		for _, tc := range badInputs {
			t.Run(tc.name, func(t *testing.T) {
				_, _, _, err := parseRawBasicConstraints(tc.raw)
				assert.Error(t, err)
			})
		}
	})

	t.Run("parseRawNameConstraints edge cases", func(t *testing.T) {
		subtree := mustMarshalASN1(t, asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagSequence,
			IsCompound: true,
			Bytes: mustMarshalASN1(t, asn1.RawValue{
				Class: asn1.ClassContextSpecific,
				Tag:   2,
				Bytes: []byte("cluster.internal"),
			}),
		})
		p0 := mustMarshalASN1(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: subtree})

		badInputs := []struct {
			name string
			raw  []byte
		}{
			{
				name: "empty NameConstraints sequence",
				raw:  mustMarshalASN1(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true}),
			},
			{
				name: "empty permittedSubtrees",
				raw: mustMarshalASN1(t, asn1.RawValue{
					Class:      asn1.ClassUniversal,
					Tag:        asn1.TagSequence,
					IsCompound: true,
					Bytes: mustMarshalASN1(t, asn1.RawValue{
						Class:      asn1.ClassContextSpecific,
						Tag:        0,
						IsCompound: true,
					}),
				}),
			},
			{
				name: "duplicate permittedSubtrees",
				raw: mustMarshalASN1(t, asn1.RawValue{
					Class:      asn1.ClassUniversal,
					Tag:        asn1.TagSequence,
					IsCompound: true,
					Bytes:      append(append([]byte{}, p0...), p0...),
				}),
			},
			{
				name: "unknown context tag",
				raw: mustMarshalASN1(t, asn1.RawValue{
					Class:      asn1.ClassUniversal,
					Tag:        asn1.TagSequence,
					IsCompound: true,
					Bytes: mustMarshalASN1(t, asn1.RawValue{
						Class:      asn1.ClassContextSpecific,
						Tag:        2,
						IsCompound: true,
						Bytes:      subtree,
					}),
				}),
			},
			{
				name: "compound dNSName",
				raw: mustMarshalASN1(t, asn1.RawValue{
					Class:      asn1.ClassUniversal,
					Tag:        asn1.TagSequence,
					IsCompound: true,
					Bytes: mustMarshalASN1(t, asn1.RawValue{
						Class:      asn1.ClassContextSpecific,
						Tag:        0,
						IsCompound: true,
						Bytes: mustMarshalASN1(t, asn1.RawValue{
							Class:      asn1.ClassUniversal,
							Tag:        asn1.TagSequence,
							IsCompound: true,
							Bytes: mustMarshalASN1(t, asn1.RawValue{
								Class:      asn1.ClassContextSpecific,
								Tag:        2,
								IsCompound: true,
								Bytes:      []byte("cluster.internal"),
							}),
						}),
					}),
				}),
			},
			{
				name: "truncated ASN.1",
				raw:  []byte{0x30, 0x05},
			},
		}
		for _, tc := range badInputs {
			t.Run(tc.name, func(t *testing.T) {
				_, _, err := parseRawNameConstraints(tc.raw)
				assert.Error(t, err)
			})
		}
	})

	t.Run("parseRawSAN edge cases", func(t *testing.T) {
		badInputs := []struct {
			name string
			raw  []byte
		}{
			{
				name: "empty SAN sequence",
				raw:  mustMarshalASN1(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true}),
			},
			{
				name: "non-context entry",
				raw: mustMarshalASN1(t, asn1.RawValue{
					Class:      asn1.ClassUniversal,
					Tag:        asn1.TagSequence,
					IsCompound: true,
					Bytes:      mustMarshalASN1(t, "svc.cluster.internal"),
				}),
			},
			{
				name: "compound dNSName",
				raw: mustMarshalASN1(t, asn1.RawValue{
					Class:      asn1.ClassUniversal,
					Tag:        asn1.TagSequence,
					IsCompound: true,
					Bytes: mustMarshalASN1(t, asn1.RawValue{
						Class:      asn1.ClassContextSpecific,
						Tag:        2,
						IsCompound: true,
						Bytes:      []byte("svc.cluster.internal"),
					}),
				}),
			},
			{
				name: "truncated ASN.1",
				raw:  []byte{0x30, 0x05},
			},
		}
		for _, tc := range badInputs {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseRawSAN(tc.raw)
				assert.Error(t, err)
			})
		}
	})

	t.Run("parseIA5DNS and parseIPv4NameConstraint and matchExpectedIPSubtrees", func(t *testing.T) {
		_, err := parseIA5DNS(nil)
		require.Error(t, err)
		_, err = parseIA5DNS([]byte("svc\x00.cluster.internal"))
		require.Error(t, err)
		_, err = parseIA5DNS([]byte("svc .cluster.internal"))
		require.Error(t, err)

		_, err = parseIPv4NameConstraint([]byte{10, 99, 1, 0})
		require.Error(t, err)
		_, err = parseIPv4NameConstraint([]byte{10, 99, 1, 0, 255, 0, 255, 0})
		require.Error(t, err)
		_, err = parseIPv4NameConstraint([]byte{10, 99, 1, 5, 255, 255, 255, 0})
		require.Error(t, err)

		p := netip.MustParsePrefix("10.99.1.0/24")
		require.Error(t, matchExpectedIPSubtrees([]netip.Prefix{p, p}, []string{"10.99.1.0/24"}))
		require.Error(t, matchExpectedIPSubtrees([]netip.Prefix{p}, []string{"10.99.1.0/24", "10.99.2.0/24"}))
		assert.Error(t, matchExpectedIPSubtrees([]netip.Prefix{p}, []string{"not-a-cidr"}))
	})

	t.Run("indexExtensions detects duplicates directly", func(t *testing.T) {
		oid := asn1.ObjectIdentifier{1, 2, 840, 113549, 99, 2}
		_, err := indexExtensions(&x509.Certificate{
			Extensions: []pkix.Extension{
				{Id: oid, Value: []byte{0x05, 0x00}},
				{Id: oid, Value: []byte{0x05, 0x00}},
			},
		})
		assert.Error(t, err)
	})
}

func TestPrivateKeyPEMAndCustodyEdgeCases(t *testing.T) {
	now := testTime()
	spec := testSpec(t)
	ca := newTestCA(t, spec, now)

	t.Run("parseSingleECDSAKeyPEM rejections", func(t *testing.T) {
		cases := []struct {
			name string
			pem  []byte
		}{
			{name: "empty", pem: nil},
			{name: "oversized", pem: bytes.Repeat([]byte("A"), maxPEMBytes+1)},
			{name: "leading garbage", pem: append([]byte("# comment\n"), ca.KeyPEM...)},
			{name: "malformed PEM", pem: []byte("-----BEGIN PRIVATE KEY-----\nbad\n")},
			{name: "PEM headers", pem: pem.EncodeToMemory(&pem.Block{
				Type:    "PRIVATE KEY",
				Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
				Bytes:   []byte{1, 2, 3},
			})},
			{name: "multiple blocks", pem: append(append([]byte{}, ca.KeyPEM...), ca.KeyPEM...)},
			{name: "malformed BEGIN before valid key", pem: append([]byte("-----BEGIN PRIVATE KEY-----\nbad\n"), ca.KeyPEM...)},
			{name: "trailing text on END PRIVATE KEY line", pem: bytes.Replace(ca.KeyPEM, []byte("-----END PRIVATE KEY-----"), []byte("-----END PRIVATE KEY----- trailing"), 1)},
			{name: "unsupported block type", pem: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{1, 2, 3}})},
			{name: "corrupt DER", pem: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{0x01, 0x02}})},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseSingleECDSAKeyPEM(tc.pem)
				assert.Error(t, err)
			})
		}
	})

	t.Run("key/cert mismatch, dir, atomic write, and serial helpers", func(t *testing.T) {
		require.Error(t, verifyKeyMatchesCert(nil, ca.Key))
		p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		require.Error(t, verifyKeyMatchesCert(ca.Cert, p384Key))
		_, err = encodeECDSAPrivateKeyPEM(p384Key)
		require.Error(t, err)
		_, err = validateCertKeyPairPEM([]byte("bad-cert"), ca.KeyPEM)
		require.Error(t, err)

		_, err = permittedIPNets(nil)
		require.Error(t, err)
		_, err = permittedIPNets([]string{"10.99.1.5/24"})
		require.Error(t, err)

		workDir := t.TempDir()
		regFile := filepath.Join(workDir, "file.txt")
		require.NoError(t, os.WriteFile(regFile, []byte("x"), 0o600))
		_, err = ensureSafeDir(regFile)
		require.Error(t, err)

		existingDir := filepath.Join(workDir, "sub")
		require.NoError(t, os.MkdirAll(existingDir, 0o750))
		require.Error(t, installFilePairAtomic(workDir, []stagedWrite{{dst: existingDir, data: []byte("data"), mode: 0o600}}, true))

		assert.Equal(t, "00", formatSerialHex(nil))
		assert.Equal(t, "00", formatSerialHex(big.NewInt(0)))
	})
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) {
	return 0, errors.New("synthetic entropy failure")
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestEntropyFailurePropagation(t *testing.T) {
	now := testTime()
	spec := testSpec(t)
	ca := newTestCA(t, spec, now)

	_, err := initRootCA(spec, now, errReader{})
	require.Error(t, err)

	_, err = issueServerLeaf(ca, "svc.cluster.internal", now, now.Add(DefaultLeafValidity), errReader{})
	require.Error(t, err)

	_, err = randomSerialNumber(errReader{})
	require.Error(t, err)

	_, err = randomSerialNumber(zeroReader{})
	assert.Error(t, err)
}
