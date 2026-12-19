// Package pki implements berth's 1-tier offline ECDSA P-256 name-constrained
// Edge Root CA, DNS-only server leaf issuance (macOS LibreSSL 2.8.3 compatible),
// Kubernetes TLS Secret YAML rendering, raw-DER ASN.1 + x509 verification, and
// certificate inspection.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"berth.io/berth/internal/config"
)

const (
	// DefaultRootValidity is the default 10-year lifetime for the offline Edge Root CA.
	DefaultRootValidity = 10 * 365 * 24 * time.Hour
	// DefaultLeafValidity is the default 1-year lifetime for issued server leaf certificates.
	DefaultLeafValidity = 365 * 24 * time.Hour
	// MaxLeafValidity is the maximum permitted lifetime (397 days) for server leaf certificates.
	MaxLeafValidity = 397 * 24 * time.Hour
	// ClockSkewBackdate is the 5-minute NotBefore backdate applied for clock-skew tolerance.
	ClockSkewBackdate = 5 * time.Minute

	// CACertFilename is the canonical filename for the Root CA certificate PEM.
	CACertFilename = "ca.crt"
	// CAKeyFilename is the canonical filename for the Root CA private key PEM.
	CAKeyFilename = "ca.key"

	// CertFileMode is the file permission mode for persisted public certificate PEMs.
	CertFileMode os.FileMode = 0o644
	// CAKeyFileMode is the strict owner read-only mode for the offline Root CA private key.
	CAKeyFileMode os.FileMode = 0o400
	// LeafKeyFileMode is the owner-only mode for server leaf private keys.
	LeafKeyFileMode os.FileMode = 0o600

	maxPEMBytes      = 1 << 20
	skiTruncBytes    = 20
	serialBitWidth   = 128
	maxCommonNameLen = 64
)

// ErrRootCAExists is returned by SaveRootCA when ca.crt or ca.key already exists
// in the target directory and force overwrite was not requested.
var ErrRootCAExists = errors.New("root CA files already exist")

// RootCA holds an offline ECDSA P-256 name-constrained Edge Root CA certificate,
// its private key, and their canonical PEM encodings.
type RootCA struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	CertPEM []byte
	KeyPEM  []byte
}

// InitRootCA generates a new 1-tier offline ECDSA P-256 Edge Root CA constrained
// by spec.PKI.PrivateDomain and spec.PKI.PermittedIPRanges with pathlen:0.
func InitRootCA(spec *config.ClusterSpec, now time.Time) (*RootCA, error) {
	if spec == nil {
		return nil, errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("invalid cluster spec: %w", err)
	}
	return initRootCA(spec, now, rand.Reader)
}

func initRootCA(spec *config.ClusterSpec, now time.Time, rng io.Reader) (*RootCA, error) {
	// ECDSA P-256 is required because macOS /usr/bin/python3 LibreSSL 2.8.3 does
	// not support Ed25519 X.509 certificates.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rng)
	if err != nil {
		return nil, fmt.Errorf("generate root CA ECDSA P-256 key: %w", err)
	}
	tmpl, err := buildRootCATemplate(spec, &key.PublicKey, resolveTime(now).Truncate(time.Second), rng)
	if err != nil {
		return nil, err
	}
	cert, certPEM, keyPEM, err := signECDSACert(rng, tmpl, tmpl, key, key)
	if err != nil {
		return nil, fmt.Errorf("root CA: %w", err)
	}
	return &RootCA{
		Cert:    cert,
		Key:     key,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

func buildRootCATemplate(spec *config.ClusterSpec, pub *ecdsa.PublicKey, nowTrunc time.Time, rng io.Reader) (*x509.Certificate, error) {
	ipNets, err := permittedIPNets(spec.PKI.PermittedIPRanges)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerialNumber(rng)
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(pub)
	if err != nil {
		return nil, err
	}
	return &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   rootCACommonName(spec.Metadata.Name),
			Organization: []string{"berth"},
		},
		NotBefore:                   nowTrunc.Add(-ClockSkewBackdate),
		NotAfter:                    nowTrunc.Add(DefaultRootValidity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		SubjectKeyId:                ski,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{spec.PKI.PrivateDomain},
		PermittedIPRanges:           ipNets,
		SignatureAlgorithm:          x509.ECDSAWithSHA256,
	}, nil
}

func rootCACommonName(clusterName string) string {
	const prefix = "berth-"
	const suffix = "-edge-root-ca"
	cn := prefix + clusterName + suffix
	if len(cn) <= maxCommonNameLen {
		return cn
	}
	maxCluster := maxCommonNameLen - len(prefix) - len(suffix)
	trimmed := strings.TrimRight(clusterName[:maxCluster], "-")
	if trimmed == "" {
		return "berth-edge-root-ca"
	}
	return prefix + trimmed + suffix
}

func signECDSACert(rng io.Reader, tmpl, parent *x509.Certificate, subjectKey, signerKey *ecdsa.PrivateKey) (*x509.Certificate, []byte, []byte, error) {
	der, err := x509.CreateCertificate(rng, tmpl, parent, &subjectKey.PublicKey, signerKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse generated certificate: %w", err)
	}
	keyPEM, err := encodeECDSAPrivateKeyPEM(subjectKey)
	if err != nil {
		return nil, nil, nil, err
	}
	return cert, encodeCertPEM(der), keyPEM, nil
}

// SaveRootCA atomically stages and installs ca.crt (0644) and ca.key (0400)
// inside dir, returning ErrRootCAExists if either file already exists.
func SaveRootCA(dir string, ca *RootCA) error {
	return SaveRootCAWithForce(dir, ca, false)
}

// SaveRootCAWithForce stages and verifies both ca.key (0400) and ca.crt (0644)
// before publishing them into dir. When force is false, files are published
// non-destructively via os.Link with rollback on partial failure and return
// ErrRootCAExists if either destination already exists. When force is true,
// ca.key then ca.crt are overwritten via separate os.Rename calls (not an
// atomic multi-file swap; LoadRootCA fails closed on any key/cert mismatch).
func SaveRootCAWithForce(dir string, ca *RootCA, force bool) error {
	if ca == nil {
		return errors.New("root CA must not be nil")
	}
	cert, err := validateCertKeyPairPEM(ca.CertPEM, ca.KeyPEM)
	if err != nil {
		return fmt.Errorf("invalid root CA material: %w", err)
	}
	if !cert.IsCA {
		return errors.New("refusing to save non-CA certificate as a Root CA")
	}
	cleanDir, err := ensureSafeDir(dir)
	if err != nil {
		return err
	}
	return installFilePairAtomic(cleanDir, []stagedWrite{
		{dst: filepath.Join(cleanDir, CAKeyFilename), data: ca.KeyPEM, mode: CAKeyFileMode},
		{dst: filepath.Join(cleanDir, CACertFilename), data: ca.CertPEM, mode: CertFileMode},
	}, force)
}

// LoadCACert reads certPath without following symlinks, verifies file custody,
// and parses a single strict CERTIFICATE PEM block.
func LoadCACert(certPath string) (*x509.Certificate, []byte, error) {
	data, err := readCustodyFile(certPath, maxPEMBytes, false)
	if err != nil {
		return nil, nil, fmt.Errorf("load CA certificate %q: %w", certPath, err)
	}
	cert, err := parseSingleCertPEM(data)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA certificate %q: %w", certPath, err)
	}
	return cert, data, nil
}

// LoadRootCA loads a Root CA certificate and ECDSA P-256 private key from disk
// without following symlinks, enforcing strict custody modes and key-pair match.
func LoadRootCA(certPath, keyPath string) (*RootCA, error) {
	cert, certPEM, err := LoadCACert(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := readCustodyFile(keyPath, maxPEMBytes, true)
	if err != nil {
		return nil, fmt.Errorf("load CA private key %q: %w", keyPath, err)
	}
	key, err := parseSingleECDSAKeyPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA private key %q: %w", keyPath, err)
	}
	if err := verifyKeyMatchesCert(cert, key); err != nil {
		return nil, fmt.Errorf("verify CA key pair: %w", err)
	}
	return &RootCA{
		Cert:    cert,
		Key:     key,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

func resolveTime(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now.UTC()
}

func randomSerialNumber(rng io.Reader) (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), serialBitWidth)
	for range 8 {
		n, err := rand.Int(rng, limit)
		if err != nil {
			return nil, fmt.Errorf("generate certificate serial number: %w", err)
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
	return nil, errors.New("failed to generate positive certificate serial number")
}

func subjectKeyID(pub *ecdsa.PublicKey) ([]byte, error) {
	ecdhPub, err := pub.ECDH()
	if err != nil {
		return nil, fmt.Errorf("encode ECDSA public key for SubjectKeyId: %w", err)
	}
	// RFC 7093 section 2 method 1: leftmost 160 bits of SHA-256 over the raw
	// subjectPublicKey octet string (avoids SHA-1).
	sum := sha256.Sum256(ecdhPub.Bytes())
	ski := make([]byte, skiTruncBytes)
	copy(ski, sum[:skiTruncBytes])
	return ski, nil
}

func permittedIPNets(cidrs []string) ([]*net.IPNet, error) {
	if len(cidrs) == 0 {
		return nil, errors.New("pki.permittedIPRanges must not be empty")
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for i, raw := range cidrs {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			return nil, fmt.Errorf("pki.permittedIPRanges[%d] %q must be a canonical IPv4 CIDR", i, raw)
		}
		addr4 := p.Addr().As4()
		ip := make(net.IP, net.IPv4len)
		copy(ip, addr4[:])
		out = append(out, &net.IPNet{
			IP:   ip,
			Mask: net.CIDRMask(p.Bits(), 32),
		})
	}
	return out, nil
}

func encodeCertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	})
}

func encodeECDSAPrivateKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	if key == nil || key.Curve != elliptic.P256() {
		return nil, errors.New("private key must be ECDSA P-256")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal ECDSA P-256 private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

func parseSingleECDSAKeyPEM(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	block, err := decodeStrictSinglePEM(pemBytes, []string{"PRIVATE KEY", "EC PRIVATE KEY"}, "private key")
	if err != nil {
		return nil, err
	}
	var parsed any
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported private key PEM block type %q", block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key must be ECDSA")
	}
	if ecKey.Curve != elliptic.P256() {
		return nil, errors.New("ECDSA private key must use P-256 curve")
	}
	return ecKey, nil
}

func verifyKeyMatchesCert(cert *x509.Certificate, key *ecdsa.PrivateKey) error {
	if cert == nil || key == nil {
		return errors.New("certificate and private key must not be nil")
	}
	if key.Curve != elliptic.P256() {
		return errors.New("private key must use ECDSA P-256 curve")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return errors.New("certificate public key must be ECDSA P-256")
	}
	if !pub.Equal(&key.PublicKey) {
		return errors.New("private key does not match certificate public key")
	}
	return nil
}

func validateCertKeyPairPEM(certPEM, keyPEM []byte) (*x509.Certificate, error) {
	cert, err := parseSingleCertPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("certificate PEM: %w", err)
	}
	key, err := parseSingleECDSAKeyPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("private key PEM: %w", err)
	}
	if err := verifyKeyMatchesCert(cert, key); err != nil {
		return nil, err
	}
	return cert, nil
}

func ensureSafeDir(dir string) (string, error) {
	if dir == "" || strings.TrimSpace(dir) != dir || strings.ContainsRune(dir, '\x00') {
		return "", errors.New("directory path must be non-empty without surrounding whitespace")
	}
	// Strip trailing slashes before O_NOFOLLOW open so POSIX path resolution
	// never dereferences a symlinked directory such as "/path/to/symdir/".
	cleanDir := filepath.Clean(dir)
	fd, err := unix.Open(cleanDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		if mkErr := os.MkdirAll(cleanDir, 0o700); mkErr != nil {
			return "", fmt.Errorf("create directory %q: %w", cleanDir, mkErr)
		}
		if os.Geteuid() == 0 {
			// Defeat BSD VFS directory GID inheritance under parent directories such as /var/db/berth.
			if chErr := os.Chown(cleanDir, 0, 0); chErr != nil {
				return "", fmt.Errorf("chown directory %q to root:wheel: %w", cleanDir, chErr)
			}
		}
		fd, err = unix.Open(cleanDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return "", fmt.Errorf("open directory %q: %w", cleanDir, err)
	}
	defer func() { _ = unix.Close(fd) }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", fmt.Errorf("fstat directory %q: %w", cleanDir, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return "", fmt.Errorf("%q is not a directory", cleanDir)
	}
	if err := validateDirCustody(cleanDir, os.FileMode(st.Mode)&os.ModePerm, st.Uid, os.Geteuid()); err != nil {
		return "", err
	}
	return cleanDir, nil
}

func validateDirCustody(dir string, perm os.FileMode, uid uint32, euid int) error {
	if perm&0o022 != 0 {
		return fmt.Errorf("directory %q mode %04o must not be group or world writable", dir, perm)
	}
	if !isAllowedOwner(uid, euid) {
		return fmt.Errorf("directory %q is owned by uid %d (must be uid 0 or current euid %d)", dir, uid, euid)
	}
	return nil
}

type stagedWrite struct {
	dst  string
	data []byte
	mode os.FileMode
}

func installFilePairAtomic(dir string, items []stagedWrite, force bool) error {
	for _, item := range items {
		if err := checkInstallTarget(item.dst, force); err != nil {
			return err
		}
	}
	tmpPaths := make([]string, 0, len(items))
	defer func() {
		for _, p := range tmpPaths {
			if p != "" {
				_ = os.Remove(p)
			}
		}
	}()
	for _, item := range items {
		tmpPath, err := stageFile(dir, item.data, item.mode)
		if err != nil {
			return err
		}
		tmpPaths = append(tmpPaths, tmpPath)
	}
	for i, item := range items {
		if err := verifyStagedFile(tmpPaths[i], int64(len(item.data)), item.mode); err != nil {
			return err
		}
	}
	return publishStagedFiles(items, tmpPaths, force)
}

func checkInstallTarget(dst string, force bool) error {
	info, err := os.Lstat(dst)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("lstat destination %q: %w", dst, err)
	}
	if !force {
		return fmt.Errorf("%w: %q", ErrRootCAExists, dst)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlink %q", dst)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite non-regular file %q", dst)
	}
	return nil
}

func stageFile(dir string, data []byte, mode os.FileMode) (string, error) {
	tmp, tmpPath, err := createStagingFile(dir)
	if err != nil {
		return "", err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("write staged file in %q: %w", dir, err)
	}
	if os.Geteuid() == 0 {
		// Prevent BSD VFS directory GID inheritance from leaking custody files
		// out of root:wheel (0:0).
		if err := tmp.Chown(0, 0); err != nil {
			_ = tmp.Close()
			return "", fmt.Errorf("chown staged file in %q: %w", dir, err)
		}
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("chmod staged file in %q: %w", dir, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("sync staged file in %q: %w", dir, err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close staged file in %q: %w", dir, err)
	}
	cleanup = false
	return tmpPath, nil
}

func verifyStagedFile(path string, wantSize int64, wantMode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("verify staged file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Size() != wantSize || info.Mode().Perm() != wantMode {
		return fmt.Errorf("staged file %q failed pre-publish integrity check", path)
	}
	return nil
}

func publishStagedFiles(items []stagedWrite, tmpPaths []string, force bool) error {
	if !force {
		linked := make([]string, 0, len(items))
		for i, item := range items {
			if err := os.Link(tmpPaths[i], item.dst); err != nil {
				for _, prev := range linked {
					_ = os.Remove(prev)
				}
				if errors.Is(err, os.ErrExist) {
					return fmt.Errorf("%w: %q", ErrRootCAExists, item.dst)
				}
				return fmt.Errorf("publish staged file %q: %w", item.dst, err)
			}
			linked = append(linked, item.dst)
		}
		return nil
	}
	for i, item := range items {
		if err := os.Rename(tmpPaths[i], item.dst); err != nil {
			return fmt.Errorf("rename staged file to %q: %w", item.dst, err)
		}
		tmpPaths[i] = ""
	}
	return nil
}

func createStagingFile(dir string) (*os.File, string, error) {
	var suffix [8]byte
	for range 16 {
		if _, err := rand.Read(suffix[:]); err != nil {
			return nil, "", fmt.Errorf("generate staging suffix: %w", err)
		}
		path := filepath.Join(dir, ".berth-pki-tmp-"+hex.EncodeToString(suffix[:]))
		fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return nil, "", fmt.Errorf("create staged file in %q: %w", dir, err)
		}
		if fd < 0 {
			return nil, "", fmt.Errorf("create staged file in %q: invalid file descriptor", dir)
		}
		return os.NewFile(uintptr(fd), path), path, nil
	}
	return nil, "", fmt.Errorf("failed to allocate unique staging file in %q", dir)
}

func readCustodyFile(path string, maxBytes int64, privateKey bool) ([]byte, error) {
	if path == "" {
		return nil, errors.New("file path must not be empty")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	if fd < 0 {
		return nil, fmt.Errorf("open %q: invalid file descriptor", path)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("fstat %q: %w", path, err)
	}
	if err := validateFileCustody(path, info.Mode().Perm(), st.Uid, st.Gid, os.Geteuid(), privateKey); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%q exceeds maximum size of %d bytes", path, maxBytes)
	}
	return data, nil
}

func validateFileCustody(path string, perm os.FileMode, uid, gid uint32, euid int, privateKey bool) error {
	if privateKey {
		if perm&0o177 != 0 {
			return fmt.Errorf("private key file %q mode %04o must restrict group, other, and execute permissions", path, perm)
		}
	} else if perm&0o022 != 0 {
		return fmt.Errorf("certificate file %q mode %04o must not be group or world writable", path, perm)
	}
	if !isAllowedOwner(uid, euid) {
		return fmt.Errorf("custody file %q is owned by uid %d (must be uid 0 or current euid %d)", path, uid, euid)
	}
	if euid == 0 && gid != 0 {
		return fmt.Errorf("custody file %q is owned by gid %d (must be gid 0)", path, gid)
	}
	return nil
}

func isAllowedOwner(uid uint32, euid int) bool {
	if uid == 0 {
		return true
	}
	if euid < 0 {
		return false
	}
	return uint64(uid) == uint64(euid)
}
