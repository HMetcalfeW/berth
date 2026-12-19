package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/pki"
)

func runPKI(args []string, stdout io.Writer, d deps) error {
	if len(args) == 0 {
		return errors.New("pki requires subcommand: init, issue, inspect, or verify")
	}
	switch args[0] {
	case "init":
		return runPKIInit(args[1:], stdout, d)
	case "issue":
		return runPKIIssue(args[1:], stdout, d)
	case "inspect":
		return runPKIInspect(args[1:], stdout, d)
	case "verify":
		return runPKIVerify(args[1:], stdout, d)
	default:
		return fmt.Errorf("unknown pki subcommand %q (expected init, issue, inspect, or verify)", args[0])
	}
}

func runPKIInit(args []string, stdout io.Writer, d deps) error {
	fs := newFlagSet("pki init")
	specPath := fs.String("spec", "", "path to ClusterSpec YAML or JSON file")
	outDir := fs.String("out-dir", "", "output directory for ca.crt and ca.key (default: <stateDir>/pki)")
	force := fs.Bool("force", false, "overwrite an existing Edge Root CA in --out-dir")
	if err := parseFlagsNoTrailing(fs, args); err != nil {
		return err
	}
	if *specPath == "" {
		return errors.New("pki init requires --spec <path>")
	}
	spec, err := config.LoadFile(*specPath)
	if err != nil {
		return fmt.Errorf("load cluster spec: %w", err)
	}
	targetDir := strings.TrimSpace(*outDir)
	if targetDir == "" {
		targetDir = filepath.Join(d.vmPaths.StateDir, "pki")
	}
	now := d.nowTime()
	ca, err := pki.InitRootCA(spec, now)
	if err != nil {
		return err
	}
	if err := pki.SaveRootCAWithForce(targetDir, ca, *force); err != nil {
		return err
	}
	info, err := pki.InspectPEM(ca.CertPEM, now)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Initialized Edge Root CA:\n  cert: %s\n  subject: %s\n  notAfter: %s\n  sha256: %s\n",
		filepath.Join(targetDir, pki.CACertFilename),
		info.Subject,
		info.NotAfter.Format(time.RFC3339),
		info.SHA256Fingerprint,
	)
	return err
}

func runPKIIssue(args []string, stdout io.Writer, d deps) error {
	fs := newFlagSet("pki issue")
	specPath := fs.String("spec", "", "path to ClusterSpec YAML or JSON file")
	caDir := fs.String("ca-dir", "", "directory containing ca.crt and ca.key")
	dnsName := fs.String("dns-name", "", "server leaf FQDN within spec.pki.privateDomain")
	leafName := fs.String("name", "", "output filename stem for <name>.crt and <name>.key (default: --dns-name)")
	outDir := fs.String("out-dir", "", "output directory for leaf certificate and key (default: --ca-dir)")
	validity := fs.Duration("validity", pki.DefaultLeafValidity, "leaf certificate validity duration (<=397d)")
	tlsNS := fs.String("tls-secret-namespace", "", "optional Kubernetes namespace to emit kubernetes.io/tls Secret YAML")
	tlsName := fs.String("tls-secret-name", "", "optional Kubernetes Secret name to emit kubernetes.io/tls Secret YAML")
	if err := parseFlagsNoTrailing(fs, args); err != nil {
		return err
	}
	if err := validatePKIIssueFlags(*specPath, *caDir, *dnsName, *tlsNS, *tlsName); err != nil {
		return err
	}
	spec, err := config.LoadFile(*specPath)
	if err != nil {
		return fmt.Errorf("load cluster spec: %w", err)
	}
	ca, err := pki.LoadRootCA(filepath.Join(*caDir, pki.CACertFilename), filepath.Join(*caDir, pki.CAKeyFilename))
	if err != nil {
		return err
	}
	now := d.nowTime()
	leaf, err := pki.IssueServerLeaf(spec, ca, *dnsName, *validity, now)
	if err != nil {
		return err
	}
	targetDir := strings.TrimSpace(*outDir)
	if targetDir == "" {
		targetDir = *caDir
	}
	stem := strings.TrimSpace(*leafName)
	if stem == "" {
		stem = *dnsName
	}
	if err := pki.SaveLeaf(targetDir, stem, leaf); err != nil {
		return err
	}
	if *tlsNS != "" {
		secretYAML, err := pki.RenderTLSSecretYAML(*tlsNS, *tlsName, leaf)
		if err != nil {
			return err
		}
		_, err = stdout.Write(secretYAML)
		return err
	}
	info, err := pki.InspectPEM(leaf.CertPEM, now)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Issued DNS-only server leaf:\n  cert: %s\n  subject: %s\n  dnsNames: %s\n  notAfter: %s\n  sha256: %s\n",
		filepath.Join(targetDir, stem+".crt"),
		info.Subject,
		strings.Join(info.DNSNames, ", "),
		info.NotAfter.Format(time.RFC3339),
		info.SHA256Fingerprint,
	)
	return err
}

func validatePKIIssueFlags(specPath, caDir, dnsName, tlsNS, tlsName string) error {
	if specPath == "" {
		return errors.New("pki issue requires --spec <path>")
	}
	if caDir == "" {
		return errors.New("pki issue requires --ca-dir <dir>")
	}
	if dnsName == "" {
		return errors.New("pki issue requires --dns-name <fqdn>")
	}
	if (tlsNS == "") != (tlsName == "") {
		return errors.New("pki issue requires both --tls-secret-namespace and --tls-secret-name together")
	}
	return nil
}

func runPKIInspect(args []string, stdout io.Writer, d deps) error {
	fs := newFlagSet("pki inspect")
	certPath := fs.String("cert", "", "path to X.509 certificate PEM file")
	asJSON := fs.Bool("json", false, "output certificate metadata as JSON")
	if err := parseFlagsNoTrailing(fs, args); err != nil {
		return err
	}
	if *certPath == "" {
		return errors.New("pki inspect requires --cert <path>")
	}
	pemBytes, err := readRegularNoFollow(*certPath)
	if err != nil {
		return fmt.Errorf("read certificate %q: %w", *certPath, err)
	}
	info, err := pki.InspectPEM(pemBytes, d.nowTime())
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(info)
	}
	return formatCertInfoText(stdout, info)
}

func formatCertInfoText(w io.Writer, info *pki.CertInfo) error {
	_, err := fmt.Fprintf(w,
		"Subject: %s\nIssuer: %s\nSerial: %s\nIsCA: %t\nPathLen: %d\nDNSNames: %s\nIPAddresses: %s\nNotBefore: %s\nNotAfter: %s\nDaysRemaining: %d\nSHA256: %s\n",
		info.Subject,
		info.Issuer,
		info.Serial,
		info.IsCA,
		info.PathLen,
		strings.Join(info.DNSNames, ", "),
		strings.Join(info.IPAddresses, ", "),
		info.NotBefore.Format(time.RFC3339),
		info.NotAfter.Format(time.RFC3339),
		info.DaysRemaining,
		info.SHA256Fingerprint,
	)
	return err
}

func runPKIVerify(args []string, stdout io.Writer, d deps) error {
	fs := newFlagSet("pki verify")
	specPath := fs.String("spec", "", "path to ClusterSpec YAML or JSON file")
	caPath := fs.String("ca", "", "path to Edge Root CA PEM certificate")
	leafPath := fs.String("leaf", "", "optional path to server leaf PEM certificate")
	dnsName := fs.String("dns-name", "", "optional expected DNS name when verifying --leaf")
	if err := parseFlagsNoTrailing(fs, args); err != nil {
		return err
	}
	if *specPath == "" {
		return errors.New("pki verify requires --spec <path>")
	}
	if *caPath == "" {
		return errors.New("pki verify requires --ca <ca.crt>")
	}
	if *dnsName != "" && *leafPath == "" {
		return errors.New("pki verify --dns-name requires --leaf <leaf.crt>")
	}
	spec, err := config.LoadFile(*specPath)
	if err != nil {
		return fmt.Errorf("load cluster spec: %w", err)
	}
	caPEM, err := readRegularNoFollow(*caPath)
	if err != nil {
		return fmt.Errorf("read CA certificate %q: %w", *caPath, err)
	}
	now := d.nowTime()
	if err := pki.VerifyRootCA(spec, caPEM, now); err != nil {
		return err
	}
	if *leafPath == "" {
		_, err = io.WriteString(stdout, "OK: edge Root CA verified\n")
		return err
	}
	leafPEM, err := readRegularNoFollow(*leafPath)
	if err != nil {
		return fmt.Errorf("read leaf certificate %q: %w", *leafPath, err)
	}
	if *dnsName != "" {
		if err := pki.VerifyServerLeaf(spec, caPEM, leafPEM, *dnsName, now); err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "OK: edge Root CA and server leaf (%s) verified\n", *dnsName)
		return err
	}
	if err := pki.VerifyPEMChain(spec, caPEM, leafPEM, now); err != nil {
		return err
	}
	_, err = io.WriteString(stdout, "OK: edge Root CA and server leaf chain verified\n")
	return err
}
