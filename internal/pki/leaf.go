package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/config"
)

// LeafCert holds an issued DNS-only ECDSA P-256 server leaf certificate,
// its private key, and their canonical PEM encodings.
type LeafCert struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	CertPEM []byte
	KeyPEM  []byte
}

// CertInfo summarizes non-secret metadata inspected from a single X.509 certificate PEM.
type CertInfo struct {
	Subject           string    `json:"subject"`
	Issuer            string    `json:"issuer"`
	Serial            string    `json:"serial"`
	DNSNames          []string  `json:"dnsNames,omitempty"`
	IPAddresses       []string  `json:"ipAddresses,omitempty"`
	IsCA              bool      `json:"isCA"`
	PathLen           int       `json:"pathLen"`
	NotBefore         time.Time `json:"notBefore"`
	NotAfter          time.Time `json:"notAfter"`
	DaysRemaining     int       `json:"daysRemaining"`
	SHA256Fingerprint string    `json:"sha256Fingerprint"`
}

// IssueServerLeaf issues an ECDSA P-256 DNS-only server leaf certificate signed
// by ca for dnsName, omitting IP SANs for macOS LibreSSL 2.8.3 compatibility.
func IssueServerLeaf(spec *config.ClusterSpec, ca *RootCA, dnsName string, validity time.Duration, now time.Time) (*LeafCert, error) {
	effectiveNow := resolveTime(now)
	if err := validateLeafIssueInputs(spec, ca, dnsName, validity, effectiveNow); err != nil {
		return nil, err
	}
	nowTrunc := effectiveNow.Truncate(time.Second)
	notBefore := nowTrunc.Add(-ClockSkewBackdate)
	if notBefore.Before(ca.Cert.NotBefore) {
		notBefore = ca.Cert.NotBefore
	}
	notAfter := nowTrunc.Add(validity)
	if notAfter.Sub(notBefore) > MaxLeafValidity {
		notAfter = notBefore.Add(MaxLeafValidity)
	}
	if notAfter.After(ca.Cert.NotAfter) {
		return nil, fmt.Errorf("leaf certificate expiry %s exceeds root CA expiry %s",
			notAfter.Format(time.RFC3339), ca.Cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return issueServerLeaf(ca, dnsName, notBefore, notAfter, rand.Reader)
}

func issueServerLeaf(ca *RootCA, dnsName string, notBefore, notAfter time.Time, rng io.Reader) (*LeafCert, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rng)
	if err != nil {
		return nil, fmt.Errorf("generate leaf ECDSA P-256 key: %w", err)
	}
	tmpl, err := buildServerLeafTemplate(ca.Cert, &leafKey.PublicKey, dnsName, notBefore, notAfter, rng)
	if err != nil {
		return nil, err
	}
	cert, certPEM, keyPEM, err := signECDSACert(rng, tmpl, ca.Cert, leafKey, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("server leaf: %w", err)
	}
	return &LeafCert{
		Cert:    cert,
		Key:     leafKey,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

func validateLeafIssueInputs(spec *config.ClusterSpec, ca *RootCA, dnsName string, validity time.Duration, effectiveNow time.Time) error {
	if spec == nil {
		return errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return fmt.Errorf("invalid cluster spec: %w", err)
	}
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		return errors.New("root CA certificate and private key must not be nil")
	}
	if err := verifyKeyMatchesCert(ca.Cert, ca.Key); err != nil {
		return fmt.Errorf("invalid root CA key pair: %w", err)
	}
	if validity < time.Second {
		return fmt.Errorf("leaf certificate validity %s must be at least 1s", validity)
	}
	if validity > MaxLeafValidity {
		return fmt.Errorf("leaf certificate validity %s exceeds maximum %s", validity, MaxLeafValidity)
	}
	if err := validateLeafDNSName(dnsName, spec.PKI.PrivateDomain); err != nil {
		return err
	}
	if len(ca.CertPEM) > 0 {
		pemCert, err := parseSingleCertPEM(ca.CertPEM)
		if err != nil {
			return fmt.Errorf("root CA PEM failed verification: %w", err)
		}
		if !bytes.Equal(pemCert.Raw, ca.Cert.Raw) {
			return errors.New("root CA CertPEM does not match parsed Cert")
		}
	}
	if err := verifyRootCert(spec, ca.Cert, effectiveNow); err != nil {
		return fmt.Errorf("root CA failed verification: %w", err)
	}
	return nil
}

func buildServerLeafTemplate(caCert *x509.Certificate, pub *ecdsa.PublicKey, dnsName string, notBefore, notAfter time.Time, rng io.Reader) (*x509.Certificate, error) {
	serial, err := randomSerialNumber(rng)
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(pub)
	if err != nil {
		return nil, err
	}
	commonName := dnsName
	if len(commonName) > maxCommonNameLen {
		// Omit CN when dnsName exceeds RFC 5280 ub-common-name (64); the full
		// FQDN is carried unconditionally in the DNSNames SAN extension.
		commonName = ""
	}
	return &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"berth"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        caCert.SubjectKeyId,
		// Strictly DNS-only SAN: macOS LibreSSL 2.8.3 fails with "unsupported name
		// constraint type" when a leaf carries an IP SAN under an IP-constrained CA.
		DNSNames:           []string{dnsName},
		IPAddresses:        nil,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, nil
}

// SaveLeaf atomically stages and writes <name>.crt (0644) and <name>.key (0600)
// inside dir, refusing reserved Root CA filenames and CA certificates.
func SaveLeaf(dir, name string, leaf *LeafCert) error {
	if !isDNS1123Subdomain(name) {
		return fmt.Errorf("leaf filename %q must be a valid DNS-1123 name", name)
	}
	if strings.EqualFold(name, "ca") || name+".crt" == CACertFilename || name+".key" == CAKeyFilename {
		return fmt.Errorf("leaf filename %q is reserved for the Edge Root CA", name)
	}
	if leaf == nil {
		return errors.New("leaf certificate must not be nil")
	}
	cert, err := validateCertKeyPairPEM(leaf.CertPEM, leaf.KeyPEM)
	if err != nil {
		return fmt.Errorf("invalid leaf certificate material: %w", err)
	}
	if cert.IsCA {
		return errors.New("refusing to save CA certificate as a leaf certificate")
	}
	cleanDir, err := ensureSafeDir(dir)
	if err != nil {
		return err
	}
	return installFilePairAtomic(cleanDir, []stagedWrite{
		{dst: filepath.Join(cleanDir, name+".key"), data: leaf.KeyPEM, mode: LeafKeyFileMode},
		{dst: filepath.Join(cleanDir, name+".crt"), data: leaf.CertPEM, mode: CertFileMode},
	}, true)
}

type tlsSecretManifest struct {
	APIVersion string            `yaml:"apiVersion"`
	Kind       string            `yaml:"kind"`
	Metadata   tlsSecretMetadata `yaml:"metadata"`
	Type       string            `yaml:"type"`
	Data       tlsSecretData     `yaml:"data"`
}

type tlsSecretMetadata struct {
	Name      *yaml.Node `yaml:"name"`
	Namespace *yaml.Node `yaml:"namespace"`
}

type tlsSecretData struct {
	TLSCrt string `yaml:"tls.crt"`
	TLSKey string `yaml:"tls.key"`
}

// RenderTLSSecretYAML renders a deterministic Kubernetes kubernetes.io/tls Secret
// YAML manifest containing base64-encoded tls.crt and tls.key, refusing CA certs.
func RenderTLSSecretYAML(namespace, secretName string, leaf *LeafCert) ([]byte, error) {
	if !isDNS1123Label(namespace) {
		return nil, fmt.Errorf("namespace %q must be a valid Kubernetes DNS-1123 label", namespace)
	}
	if !isDNS1123Subdomain(secretName) {
		return nil, fmt.Errorf("secret name %q must be a valid Kubernetes DNS-1123 subdomain", secretName)
	}
	if leaf == nil {
		return nil, errors.New("leaf certificate must not be nil")
	}
	cert, err := validateCertKeyPairPEM(leaf.CertPEM, leaf.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("invalid leaf certificate material: %w", err)
	}
	if cert.IsCA {
		return nil, errors.New("refusing to render CA certificate into a Kubernetes TLS Secret")
	}

	manifest := tlsSecretManifest{
		APIVersion: "v1",
		Kind:       "Secret",
		Metadata: tlsSecretMetadata{
			Name:      yamlStringNode(secretName),
			Namespace: yamlStringNode(namespace),
		},
		Type: "kubernetes.io/tls",
		Data: tlsSecretData{
			TLSCrt: base64.StdEncoding.EncodeToString(leaf.CertPEM),
			TLSKey: base64.StdEncoding.EncodeToString(leaf.KeyPEM),
		},
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&manifest); err != nil {
		_ = enc.Close()
		return nil, fmt.Errorf("encode TLS secret YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("finalize TLS secret YAML: %w", err)
	}
	return buf.Bytes(), nil
}

func yamlStringNode(val string) *yaml.Node {
	node := &yaml.Node{
		Kind:  yaml.ScalarNode,
		Tag:   "!!str",
		Value: val,
	}
	if needsYAMLStringQuote(val) {
		node.Style = yaml.DoubleQuotedStyle
	}
	return node
}

func needsYAMLStringQuote(s string) bool {
	switch strings.ToLower(s) {
	case "y", "n", "yes", "no", "true", "false", "on", "off", "null", "~":
		return true
	}
	return len(s) > 0 && s[0] >= '0' && s[0] <= '9'
}

// InspectPEM parses a single strict CERTIFICATE PEM block and extracts non-secret
// subject, issuer, SAN, constraint, validity, and SHA-256 fingerprint metadata.
func InspectPEM(certPEM []byte, now time.Time) (*CertInfo, error) {
	cert, err := parseSingleCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	effectiveNow := resolveTime(now)
	dnsNames := make([]string, len(cert.DNSNames))
	copy(dnsNames, cert.DNSNames)

	ipAddrs := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		ipAddrs = append(ipAddrs, ip.String())
	}

	sum := sha256.Sum256(cert.Raw)
	daysRemaining := int(math.Floor(cert.NotAfter.Sub(effectiveNow).Seconds() / 86400))

	return &CertInfo{
		Subject:           cert.Subject.String(),
		Issuer:            cert.Issuer.String(),
		Serial:            formatSerialHex(cert.SerialNumber),
		DNSNames:          dnsNames,
		IPAddresses:       ipAddrs,
		IsCA:              cert.IsCA,
		PathLen:           cert.MaxPathLen,
		NotBefore:         cert.NotBefore.UTC(),
		NotAfter:          cert.NotAfter.UTC(),
		DaysRemaining:     daysRemaining,
		SHA256Fingerprint: hex.EncodeToString(sum[:]),
	}, nil
}

func validateLeafDNSName(dnsName, privateDomain string) error {
	if dnsName == "" {
		return errors.New("leaf DNS name must not be empty")
	}
	if strings.ContainsAny(dnsName, "* \t\r\n") {
		return fmt.Errorf("leaf DNS name %q must not contain wildcards or whitespace", dnsName)
	}
	for i := range len(dnsName) {
		if dnsName[i] < 0x20 || dnsName[i] == 0x7f {
			return fmt.Errorf("leaf DNS name %q must not contain control characters", dnsName)
		}
	}
	if _, err := netip.ParseAddr(dnsName); err == nil {
		return fmt.Errorf("leaf DNS name %q must not be an IP address literal", dnsName)
	}
	if !isDNS1123Subdomain(dnsName) {
		return fmt.Errorf("leaf DNS name %q must be a lowercase DNS-1123 subdomain", dnsName)
	}
	if strings.EqualFold(dnsName, privateDomain) || !MatchesDomainBoundary(dnsName, privateDomain) {
		return fmt.Errorf("leaf DNS name %q must be a strict dot-boundary subdomain of %q", dnsName, privateDomain)
	}
	return nil
}

func isDNS1123Label(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlphaNum {
			continue
		}
		if c == '-' && i > 0 && i < len(s)-1 {
			continue
		}
		return false
	}
	return true
}

func isDNS1123Subdomain(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if !isDNS1123Label(label) {
			return false
		}
	}
	return true
}

func formatSerialHex(serial *big.Int) string {
	if serial == nil || len(serial.Bytes()) == 0 {
		return "00"
	}
	return hex.EncodeToString(serial.Bytes())
}
