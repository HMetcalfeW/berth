package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"berth.io/berth/internal/config"
)

var (
	oidExtSubjectAltName   = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidExtBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidExtNameConstraints  = asn1.ObjectIdentifier{2, 5, 29, 30}
)

// MatchesDomainBoundary reports whether dnsName matches domain on an RFC 5280
// section 4.2.1.10 dot boundary (case-insensitively on valid DNS-1123 labels).
// A leading dot on domain requires a strict subdomain; otherwise either an exact
// match or a dot-separated descendant matches. Wildcards and control characters
// always return false.
func MatchesDomainBoundary(dnsName, domain string) bool {
	if dnsName == "" || domain == "" {
		return false
	}
	host := strings.ToLower(dnsName)
	constraint := strings.ToLower(domain)
	if !isDNS1123Subdomain(host) {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	if strings.HasPrefix(constraint, ".") {
		base := constraint[1:]
		if !isDNS1123Subdomain(base) {
			return false
		}
		return len(host) > len(constraint) && strings.HasSuffix(host, constraint)
	}
	if !isDNS1123Subdomain(constraint) {
		return false
	}
	return host == constraint || strings.HasSuffix(host, "."+constraint)
}

// VerifyRootCA strictly verifies caPEM using both raw-DER ASN.1 extension
// parsing and crypto/x509 checks against spec.PKI at time now.
func VerifyRootCA(spec *config.ClusterSpec, caPEM []byte, now time.Time) error {
	if spec == nil {
		return errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return fmt.Errorf("invalid cluster spec: %w", err)
	}
	cert, err := parseSingleCertPEM(caPEM)
	if err != nil {
		return fmt.Errorf("root CA PEM: %w", err)
	}
	return verifyRootCert(spec, cert, resolveTime(now))
}

// VerifyServerLeaf strictly verifies caPEM, leafPEM, raw-DER extensions,
// DNS-only SANs (zero IP SANs), dot-boundary domain matching against
// spec.PKI.PrivateDomain, expectedDNS ownership, and full x509 chain trust.
func VerifyServerLeaf(spec *config.ClusterSpec, caPEM, leafPEM []byte, expectedDNS string, now time.Time) error {
	if spec == nil {
		return errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return fmt.Errorf("invalid cluster spec: %w", err)
	}
	if err := validateLeafDNSName(expectedDNS, spec.PKI.PrivateDomain); err != nil {
		return fmt.Errorf("expected DNS name: %w", err)
	}
	effectiveNow := resolveTime(now)
	caCert, err := parseSingleCertPEM(caPEM)
	if err != nil {
		return fmt.Errorf("root CA PEM: %w", err)
	}
	if err := verifyRootCert(spec, caCert, effectiveNow); err != nil {
		return err
	}
	leafCert, err := parseSingleCertPEM(leafPEM)
	if err != nil {
		return fmt.Errorf("server leaf PEM: %w", err)
	}
	return verifyLeafAgainstCA(spec, caCert, leafCert, expectedDNS, effectiveNow)
}

// VerifyPEMChain strictly verifies caPEM and leafPEM together, checking all
// raw-DER CA and leaf invariants and verifying the full x509 chain for every
// DNS SAN declared by the leaf certificate.
func VerifyPEMChain(spec *config.ClusterSpec, caPEM, leafPEM []byte, now time.Time) error {
	if spec == nil {
		return errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return fmt.Errorf("invalid cluster spec: %w", err)
	}
	effectiveNow := resolveTime(now)
	caCert, err := parseSingleCertPEM(caPEM)
	if err != nil {
		return fmt.Errorf("root CA PEM: %w", err)
	}
	if err := verifyRootCert(spec, caCert, effectiveNow); err != nil {
		return err
	}
	leafCert, err := parseSingleCertPEM(leafPEM)
	if err != nil {
		return fmt.Errorf("server leaf PEM: %w", err)
	}
	return verifyLeafAgainstCA(spec, caCert, leafCert, "", effectiveNow)
}

func decodeStrictSinglePEM(pemBytes []byte, allowedTypes []string, label string) (*pem.Block, error) {
	if len(pemBytes) == 0 {
		return nil, fmt.Errorf("%s PEM is empty", label)
	}
	if len(pemBytes) > maxPEMBytes {
		return nil, fmt.Errorf("%s PEM exceeds %d bytes", label, maxPEMBytes)
	}
	trimmed := bytes.TrimSpace(pemBytes)
	// Guard against encoding/pem.Decode silently skipping malformed or unclosed
	// leading blocks before decoding a subsequent valid block.
	if bytes.Count(trimmed, []byte("-----BEGIN ")) != 1 || bytes.Count(trimmed, []byte("-----END ")) != 1 {
		return nil, fmt.Errorf("%s PEM must contain exactly one BEGIN/END armor pair", label)
	}
	firstNL := bytes.IndexByte(trimmed, '\n')
	if firstNL < 0 {
		return nil, fmt.Errorf("%s PEM must contain multi-line armor", label)
	}
	firstLine := string(bytes.TrimSuffix(trimmed[:firstNL], []byte{'\r'}))
	lastNL := bytes.LastIndexByte(trimmed, '\n')
	lastLine := string(bytes.TrimSuffix(trimmed[lastNL+1:], []byte{'\r'}))

	matchedType := ""
	for _, allowed := range allowedTypes {
		if firstLine == "-----BEGIN "+allowed+"-----" {
			matchedType = allowed
			break
		}
	}
	if matchedType == "" {
		return nil, fmt.Errorf("%s PEM header %q is not an allowed block type", label, firstLine)
	}
	if lastLine != "-----END "+matchedType+"-----" {
		return nil, fmt.Errorf("%s PEM footer %q must exactly match %q", label, lastLine, "-----END "+matchedType+"-----")
	}
	block, rest := pem.Decode(trimmed)
	if block == nil {
		return nil, fmt.Errorf("invalid %s PEM encoding", label)
	}
	if block.Type != matchedType {
		return nil, fmt.Errorf("%s PEM block type %q does not match header %q", label, block.Type, matchedType)
	}
	if len(block.Headers) != 0 {
		return nil, fmt.Errorf("%s PEM must not contain PEM headers", label)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%s PEM must contain exactly one block", label)
	}
	return block, nil
}

func parseSingleCertPEM(pemBytes []byte) (*x509.Certificate, error) {
	block, err := decodeStrictSinglePEM(pemBytes, []string{"CERTIFICATE"}, "certificate")
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse X.509 certificate DER: %w", err)
	}
	return cert, nil
}

func verifyRootCert(spec *config.ClusterSpec, cert *x509.Certificate, now time.Time) error {
	if err := verifyECDSAP256PublicKey(cert.PublicKey); err != nil {
		return fmt.Errorf("root CA public key: %w", err)
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		return fmt.Errorf("root CA signature algorithm %s must be ECDSA-SHA256", cert.SignatureAlgorithm)
	}
	if cert.SerialNumber == nil || cert.SerialNumber.Sign() <= 0 {
		return errors.New("root CA serial number must be positive")
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return errors.New("root CA issuer does not match subject (must be self-issued)")
	}
	if len(cert.UnhandledCriticalExtensions) != 0 {
		return fmt.Errorf("root CA contains unhandled critical extensions: %v", cert.UnhandledCriticalExtensions)
	}
	if strings.TrimSpace(cert.Subject.CommonName) == "" {
		return errors.New("root CA subject CommonName must not be empty")
	}
	if len(cert.Subject.CommonName) > maxCommonNameLen {
		return fmt.Errorf("root CA subject CommonName exceeds RFC 5280 limit of %d characters", maxCommonNameLen)
	}
	if len(cert.SubjectKeyId) == 0 {
		return errors.New("root CA missing SubjectKeyId")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("root CA missing KeyUsageCertSign")
	}
	if cert.KeyUsage&^(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return errors.New("root CA carries disallowed KeyUsage bits")
	}
	if err := verifyCertTimeWindow("root CA", cert, now); err != nil {
		return err
	}
	exts, err := indexExtensions(cert)
	if err != nil {
		return fmt.Errorf("root CA extensions: %w", err)
	}
	if err := verifyRootBasicConstraints(exts, cert); err != nil {
		return err
	}
	if err := verifyRootNameConstraints(exts, spec); err != nil {
		return err
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return fmt.Errorf("root CA self-signature verification failed: %w", err)
	}
	return nil
}

func verifyLeafAgainstCA(spec *config.ClusterSpec, caCert, leafCert *x509.Certificate, expectedDNS string, now time.Time) error {
	if err := verifyECDSAP256PublicKey(leafCert.PublicKey); err != nil {
		return fmt.Errorf("leaf public key: %w", err)
	}
	if leafCert.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		return fmt.Errorf("leaf signature algorithm %s must be ECDSA-SHA256", leafCert.SignatureAlgorithm)
	}
	if leafCert.SerialNumber == nil || leafCert.SerialNumber.Sign() <= 0 {
		return errors.New("leaf serial number must be positive")
	}
	if len(leafCert.UnhandledCriticalExtensions) != 0 {
		return fmt.Errorf("leaf certificate contains unhandled critical extensions: %v", leafCert.UnhandledCriticalExtensions)
	}
	if err := verifyLeafUsagesAndValidity(leafCert, now); err != nil {
		return err
	}
	exts, err := indexExtensions(leafCert)
	if err != nil {
		return fmt.Errorf("leaf extensions: %w", err)
	}
	if err := verifyLeafBasicAndNC(exts, leafCert); err != nil {
		return err
	}
	dnsNames, err := verifyLeafSANsAndCN(exts, leafCert, spec.PKI.PrivateDomain, expectedDNS)
	if err != nil {
		return err
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	targets := dnsNames
	if expectedDNS != "" {
		targets = []string{expectedDNS}
	}
	for _, target := range targets {
		chains, err := leafCert.Verify(x509.VerifyOptions{
			Roots:       roots,
			DNSName:     target,
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		if err != nil {
			return fmt.Errorf("verify server leaf chain for %q: %w", target, err)
		}
		if len(chains) == 0 {
			return fmt.Errorf("verify server leaf chain for %q: no valid chain", target)
		}
	}
	return nil
}

func verifyECDSAP256PublicKey(pub any) error {
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("must be ECDSA (Ed25519 and RSA are not permitted)")
	}
	if ecPub.Curve != elliptic.P256() {
		return errors.New("ECDSA key must use P-256 curve")
	}
	return nil
}

func verifyCertTimeWindow(label string, cert *x509.Certificate, now time.Time) error {
	if !cert.NotBefore.Before(cert.NotAfter) {
		return fmt.Errorf("%s NotBefore (%s) must precede NotAfter (%s)",
			label, cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339))
	}
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("%s is not yet valid until %s", label, cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(cert.NotAfter) {
		return fmt.Errorf("%s expired at %s", label, cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

func indexExtensions(cert *x509.Certificate) (map[string]pkix.Extension, error) {
	exts := make(map[string]pkix.Extension, len(cert.Extensions))
	for _, ext := range cert.Extensions {
		key := ext.Id.String()
		if _, dup := exts[key]; dup {
			return nil, fmt.Errorf("duplicate X.509 extension OID %s", key)
		}
		exts[key] = ext
	}
	return exts, nil
}

func verifyRootBasicConstraints(exts map[string]pkix.Extension, cert *x509.Certificate) error {
	ext, ok := exts[oidExtBasicConstraints.String()]
	if !ok {
		return errors.New("root CA missing BasicConstraints extension (2.5.29.19)")
	}
	if !ext.Critical {
		return errors.New("root CA BasicConstraints extension must be marked critical")
	}
	isCA, pathLen, hasPathLen, err := parseRawBasicConstraints(ext.Value)
	if err != nil {
		return fmt.Errorf("root CA BasicConstraints: %w", err)
	}
	if !isCA || !hasPathLen || pathLen != 0 {
		return fmt.Errorf("root CA BasicConstraints must be CA:TRUE, pathlen:0 (got isCA=%v hasPathLen=%v pathLen=%d)",
			isCA, hasPathLen, pathLen)
	}
	if !cert.BasicConstraintsValid || !cert.IsCA || !cert.MaxPathLenZero || cert.MaxPathLen != 0 {
		return errors.New("root CA parsed BasicConstraints failed CA:TRUE pathlen:0 check")
	}
	return nil
}

func verifyRootNameConstraints(exts map[string]pkix.Extension, spec *config.ClusterSpec) error {
	ext, ok := exts[oidExtNameConstraints.String()]
	if !ok {
		return errors.New("root CA missing NameConstraints extension (2.5.29.30)")
	}
	if !ext.Critical {
		return errors.New("root CA NameConstraints extension must be marked critical")
	}
	dnsSubtrees, ipSubtrees, err := parseRawNameConstraints(ext.Value)
	if err != nil {
		return fmt.Errorf("root CA NameConstraints: %w", err)
	}
	if len(dnsSubtrees) != 1 || !strings.EqualFold(dnsSubtrees[0], spec.PKI.PrivateDomain) {
		return fmt.Errorf("root CA permitted DNS subtrees %v must match [%q] exactly",
			dnsSubtrees, spec.PKI.PrivateDomain)
	}
	if err := matchExpectedIPSubtrees(ipSubtrees, spec.PKI.PermittedIPRanges); err != nil {
		return fmt.Errorf("root CA permitted IP subtrees: %w", err)
	}
	return nil
}

func verifyLeafBasicAndNC(exts map[string]pkix.Extension, cert *x509.Certificate) error {
	if cert.IsCA {
		return errors.New("leaf certificate must not be a CA")
	}
	if ext, ok := exts[oidExtBasicConstraints.String()]; ok {
		isCA, _, hasPathLen, err := parseRawBasicConstraints(ext.Value)
		if err != nil {
			return fmt.Errorf("leaf BasicConstraints: %w", err)
		}
		if isCA || hasPathLen {
			return errors.New("leaf BasicConstraints must set CA:FALSE with no pathlen")
		}
	}
	if _, hasNC := exts[oidExtNameConstraints.String()]; hasNC {
		return errors.New("leaf certificate must not carry NameConstraints extension")
	}
	return nil
}

func verifyLeafUsagesAndValidity(cert *x509.Certificate, now time.Time) error {
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("leaf certificate missing KeyUsageDigitalSignature")
	}
	if cert.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return errors.New("leaf certificate must not carry CA KeyUsage bits")
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return errors.New("leaf certificate missing ExtKeyUsageServerAuth")
	}
	if slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return errors.New("leaf certificate must not carry ExtKeyUsageAny")
	}
	if err := verifyCertTimeWindow("leaf certificate", cert, now); err != nil {
		return err
	}
	if cert.NotAfter.Sub(cert.NotBefore) > MaxLeafValidity {
		return fmt.Errorf("leaf certificate lifetime %s exceeds maximum %s",
			cert.NotAfter.Sub(cert.NotBefore), MaxLeafValidity)
	}
	return nil
}

func verifyLeafSANsAndCN(exts map[string]pkix.Extension, cert *x509.Certificate, privateDomain, expectedDNS string) ([]string, error) {
	ext, ok := exts[oidExtSubjectAltName.String()]
	if !ok {
		return nil, errors.New("leaf certificate missing SubjectAltName extension (2.5.29.17)")
	}
	dnsNames, err := parseRawSAN(ext.Value)
	if err != nil {
		return nil, err
	}
	if len(cert.IPAddresses) != 0 || len(cert.EmailAddresses) != 0 || len(cert.URIs) != 0 {
		return nil, errors.New("leaf certificate must carry DNS-only SANs (zero IP, email, or URI SANs)")
	}
	for _, name := range dnsNames {
		if err := validateStrictSubdomainASCII(name, privateDomain); err != nil {
			return nil, fmt.Errorf("leaf DNS SAN %q: %w", name, err)
		}
	}
	cn := cert.Subject.CommonName
	if cn == "" {
		if !allDNSExceedCommonNameLimit(dnsNames) {
			return nil, errors.New("leaf certificate Subject CommonName must not be empty")
		}
	} else {
		if len(cn) > maxCommonNameLen {
			return nil, fmt.Errorf("leaf Subject CommonName exceeds RFC 5280 limit of %d characters", maxCommonNameLen)
		}
		if err := validateStrictSubdomainASCII(cn, privateDomain); err != nil {
			return nil, fmt.Errorf("leaf Subject CommonName %q: %w", cn, err)
		}
		if !containsFold(dnsNames, cn) {
			return nil, fmt.Errorf("leaf Subject CommonName %q does not match any leaf DNS SAN %v", cn, dnsNames)
		}
	}
	if expectedDNS != "" && !containsFold(dnsNames, expectedDNS) {
		return nil, fmt.Errorf("leaf DNS SANs %v do not include expected DNS name %q", dnsNames, expectedDNS)
	}
	return dnsNames, nil
}

func allDNSExceedCommonNameLimit(dnsNames []string) bool {
	if len(dnsNames) == 0 {
		return false
	}
	for _, name := range dnsNames {
		if len(name) <= maxCommonNameLen {
			return false
		}
	}
	return true
}

func validateStrictSubdomainASCII(name, privateDomain string) error {
	if strings.ContainsAny(name, "* \t\r\n") {
		return errors.New("must not contain wildcards or whitespace")
	}
	for i := range len(name) {
		if name[i] < 0x20 || name[i] == 0x7f {
			return errors.New("must not contain control characters")
		}
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return errors.New("must not be an IP literal")
	}
	if strings.EqualFold(name, privateDomain) || !MatchesDomainBoundary(name, privateDomain) {
		return fmt.Errorf("must be a strict RFC 5280 dot-boundary subdomain of %q", privateDomain)
	}
	return nil
}

func containsFold(items []string, target string) bool {
	for _, item := range items {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}

func parseRawBasicConstraints(der []byte) (isCA bool, pathLen int, hasPathLen bool, err error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil {
		return false, -1, false, fmt.Errorf("unmarshal ASN.1: %w", err)
	}
	if len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return false, -1, false, errors.New("must be a single ASN.1 SEQUENCE")
	}
	rem := seq.Bytes
	if len(rem) == 0 {
		return false, -1, false, nil
	}
	var elem asn1.RawValue
	rem, err = asn1.Unmarshal(rem, &elem)
	if err != nil {
		return false, -1, false, fmt.Errorf("unmarshal element: %w", err)
	}
	if elem.Class == asn1.ClassUniversal && elem.Tag == asn1.TagBoolean && !elem.IsCompound {
		if _, err := asn1.Unmarshal(elem.FullBytes, &isCA); err != nil {
			return false, -1, false, fmt.Errorf("parse cA boolean: %w", err)
		}
		if len(rem) == 0 {
			return isCA, -1, false, nil
		}
		rem, err = asn1.Unmarshal(rem, &elem)
		if err != nil {
			return false, -1, false, fmt.Errorf("unmarshal pathLenConstraint: %w", err)
		}
	}
	if elem.Class != asn1.ClassUniversal || elem.Tag != asn1.TagInteger || elem.IsCompound {
		return false, -1, false, errors.New("pathLenConstraint must be an ASN.1 INTEGER")
	}
	if _, err := asn1.Unmarshal(elem.FullBytes, &pathLen); err != nil {
		return false, -1, false, fmt.Errorf("parse pathLenConstraint: %w", err)
	}
	if pathLen < 0 {
		return false, -1, false, fmt.Errorf("pathLenConstraint %d must be non-negative", pathLen)
	}
	if len(rem) != 0 {
		return false, -1, false, errors.New("contains unexpected trailing elements")
	}
	return isCA, pathLen, true, nil
}

func parseRawNameConstraints(der []byte) ([]string, []netip.Prefix, error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil {
		return nil, nil, fmt.Errorf("unmarshal ASN.1: %w", err)
	}
	if len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, nil, errors.New("must be a single ASN.1 SEQUENCE")
	}
	rem := seq.Bytes
	var dnsSubtrees []string
	var ipSubtrees []netip.Prefix
	seenPermitted := false
	for len(rem) > 0 {
		var field asn1.RawValue
		rem, err = asn1.Unmarshal(rem, &field)
		if err != nil {
			return nil, nil, fmt.Errorf("unmarshal field: %w", err)
		}
		if field.Class != asn1.ClassContextSpecific || !field.IsCompound {
			return nil, nil, fmt.Errorf("unexpected field class=%d tag=%d", field.Class, field.Tag)
		}
		switch field.Tag {
		case 0:
			if seenPermitted {
				return nil, nil, errors.New("duplicate permittedSubtrees")
			}
			seenPermitted = true
			dnsSubtrees, ipSubtrees, err = parsePermittedSubtrees(field.Bytes)
			if err != nil {
				return nil, nil, err
			}
		case 1:
			return nil, nil, errors.New("excludedSubtrees are forbidden")
		default:
			return nil, nil, fmt.Errorf("unexpected context tag [%d]", field.Tag)
		}
	}
	if !seenPermitted {
		return nil, nil, errors.New("missing permittedSubtrees")
	}
	return dnsSubtrees, ipSubtrees, nil
}

func parsePermittedSubtrees(raw []byte) ([]string, []netip.Prefix, error) {
	if len(raw) == 0 {
		return nil, nil, errors.New("permittedSubtrees must not be empty")
	}
	rem := raw
	var dnsSubtrees []string
	var ipSubtrees []netip.Prefix
	for len(rem) > 0 {
		var subtree asn1.RawValue
		var err error
		rem, err = asn1.Unmarshal(rem, &subtree)
		if err != nil {
			return nil, nil, fmt.Errorf("unmarshal GeneralSubtree: %w", err)
		}
		if subtree.Class != asn1.ClassUniversal || subtree.Tag != asn1.TagSequence || !subtree.IsCompound {
			return nil, nil, errors.New("GeneralSubtree must be an ASN.1 SEQUENCE")
		}
		var base asn1.RawValue
		subRem, err := asn1.Unmarshal(subtree.Bytes, &base)
		if err != nil {
			return nil, nil, fmt.Errorf("unmarshal GeneralSubtree base: %w", err)
		}
		if len(subRem) != 0 {
			return nil, nil, errors.New("GeneralSubtree must not set minimum or maximum distance fields")
		}
		if base.Class != asn1.ClassContextSpecific || base.IsCompound {
			return nil, nil, fmt.Errorf("GeneralSubtree base must be a primitive context-specific GeneralName (class=%d tag=%d)", base.Class, base.Tag)
		}
		switch base.Tag {
		case 2:
			name, err := parseIA5DNS(base.Bytes)
			if err != nil {
				return nil, nil, fmt.Errorf("dNSName [2]: %w", err)
			}
			dnsSubtrees = append(dnsSubtrees, name)
		case 7:
			prefix, err := parseIPv4NameConstraint(base.Bytes)
			if err != nil {
				return nil, nil, fmt.Errorf("iPAddress [7]: %w", err)
			}
			ipSubtrees = append(ipSubtrees, prefix)
		default:
			return nil, nil, fmt.Errorf("unsupported GeneralName tag [%d] (only dNSName [2] and iPAddress [7] allowed)", base.Tag)
		}
	}
	return dnsSubtrees, ipSubtrees, nil
}

func parseRawSAN(der []byte) ([]string, error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil {
		return nil, fmt.Errorf("unmarshal SubjectAltName: %w", err)
	}
	if len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, errors.New("SubjectAltName must be a single ASN.1 SEQUENCE")
	}
	rem := seq.Bytes
	if len(rem) == 0 {
		return nil, errors.New("SubjectAltName must not be empty")
	}
	var dnsNames []string
	for len(rem) > 0 {
		var gn asn1.RawValue
		rem, err = asn1.Unmarshal(rem, &gn)
		if err != nil {
			return nil, fmt.Errorf("unmarshal SubjectAltName entry: %w", err)
		}
		if gn.Class != asn1.ClassContextSpecific {
			return nil, fmt.Errorf("SubjectAltName entry must be context-specific (class=%d tag=%d)", gn.Class, gn.Tag)
		}
		switch gn.Tag {
		case 2:
			if gn.IsCompound {
				return nil, errors.New("SubjectAltName dNSName [2] must be primitive")
			}
			name, err := parseIA5DNS(gn.Bytes)
			if err != nil {
				return nil, fmt.Errorf("SubjectAltName dNSName [2]: %w", err)
			}
			dnsNames = append(dnsNames, name)
		case 7:
			return nil, errors.New("leaf certificate must not contain iPAddress [7] SANs (incompatible with macOS LibreSSL 2.8.3 IP name constraints)")
		default:
			return nil, fmt.Errorf("leaf SubjectAltName contains forbidden GeneralName tag [%d] (only dNSName [2] allowed)", gn.Tag)
		}
	}
	return dnsNames, nil
}

func parseIA5DNS(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", errors.New("empty IA5String DNS name")
	}
	for _, b := range raw {
		if b < 0x21 || b > 0x7e {
			return "", fmt.Errorf("invalid IA5String byte 0x%02x in DNS name", b)
		}
	}
	return string(raw), nil
}

func parseIPv4NameConstraint(raw []byte) (netip.Prefix, error) {
	if len(raw) != 2*net.IPv4len {
		return netip.Prefix{}, fmt.Errorf("expected 8-byte IPv4 address+mask, got %d bytes", len(raw))
	}
	var addrBytes [4]byte
	copy(addrBytes[:], raw[:4])
	mask := net.IPMask(raw[4:8])
	ones, bits := mask.Size()
	if bits != 32 {
		return netip.Prefix{}, errors.New("non-contiguous IPv4 subnet mask")
	}
	prefix := netip.PrefixFrom(netip.AddrFrom4(addrBytes), ones)
	if prefix != prefix.Masked() {
		return netip.Prefix{}, fmt.Errorf("IPv4 prefix %s has non-zero host bits", prefix)
	}
	return prefix, nil
}

func matchExpectedIPSubtrees(got []netip.Prefix, wantCIDRs []string) error {
	want := make(map[netip.Prefix]struct{}, len(wantCIDRs))
	for _, raw := range wantCIDRs {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			return fmt.Errorf("invalid expected IP range %q", raw)
		}
		want[p] = struct{}{}
	}
	seen := make(map[netip.Prefix]struct{}, len(got))
	for _, p := range got {
		if _, dup := seen[p]; dup {
			return fmt.Errorf("duplicate permitted IP range %s", p)
		}
		if _, ok := want[p]; !ok {
			return fmt.Errorf("unexpected permitted IP range %s", p)
		}
		seen[p] = struct{}{}
	}
	if len(seen) != len(want) {
		return fmt.Errorf("got %d permitted IP ranges, expected %d", len(seen), len(want))
	}
	return nil
}
