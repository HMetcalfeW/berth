// Package security renders cluster-level Pod Security Admission, inline-CEL
// ValidatingAdmissionPolicy, and generic guest AppArmor userns artifacts from
// a validated ClusterSpec.
package security

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/config"
)

const (
	// PSAConfigPath is the guest path for the k3s Pod Security Admission configuration.
	PSAConfigPath = "/etc/rancher/k3s/psa-config.yaml"
	// PSALabelEnforce enforces a Pod Security Standard level on a namespace.
	PSALabelEnforce = "pod-security.kubernetes.io/enforce"
	// PSALabelEnforceVersion pins the Pod Security Standard enforce version.
	PSALabelEnforceVersion = "pod-security.kubernetes.io/enforce-version"
	// PSALabelWarn warns on a Pod Security Standard level on a namespace.
	PSALabelWarn = "pod-security.kubernetes.io/warn"
	// PSALabelWarnVersion pins the Pod Security Standard warn version.
	PSALabelWarnVersion = "pod-security.kubernetes.io/warn-version"
	// PSALabelAudit audits a Pod Security Standard level on a namespace.
	PSALabelAudit = "pod-security.kubernetes.io/audit"
	// PSALabelAuditVersion pins the Pod Security Standard audit version.
	PSALabelAuditVersion = "pod-security.kubernetes.io/audit-version"
	// PSAVersionLatest selects the latest Pod Security Standard version.
	PSAVersionLatest = "latest"

	// NamespaceKubeSystem is the Kubernetes control-plane system namespace.
	NamespaceKubeSystem = "kube-system"
	// NamespaceBerthSystem is the berth control-plane namespace.
	NamespaceBerthSystem = "berth-system"
)

const psaConfigYAML = `apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
  - name: PodSecurity
    configuration:
      apiVersion: pod-security.admission.config.k8s.io/v1
      kind: PodSecurityConfiguration
      defaults:
        enforce: restricted
        enforce-version: latest
        audit: restricted
        audit-version: latest
        warn: restricted
        warn-version: latest
      exemptions:
        usernames: []
        runtimeClasses: []
        namespaces: []
`

// NamespacePSALabels describes the deterministic Pod Security Admission label set
// applied to a single Kubernetes Namespace.
type NamespacePSALabels struct {
	Namespace string
	Enforce   string
	Warn      string
	Audit     string
	Version   string
}

// Labels returns the complete six-label Kubernetes Pod Security Admission map.
func (n NamespacePSALabels) Labels() map[string]string {
	version := n.Version
	if version == "" {
		version = PSAVersionLatest
	}
	return map[string]string{
		PSALabelEnforce:        n.Enforce,
		PSALabelEnforceVersion: version,
		PSALabelWarn:           n.Warn,
		PSALabelWarnVersion:    version,
		PSALabelAudit:          n.Audit,
		PSALabelAuditVersion:   version,
	}
}

type namespaceDoc struct {
	APIVersion string           `yaml:"apiVersion"`
	Kind       string           `yaml:"kind"`
	Metadata   namespaceMetaDoc `yaml:"metadata"`
}

type namespaceMetaDoc struct {
	Name   string            `yaml:"name"`
	Labels map[string]string `yaml:"labels"`
}

// RenderPSAConfig returns the deterministic /etc/rancher/k3s/psa-config.yaml
// AdmissionConfiguration enforcing restricted defaults with zero namespace exemptions.
func RenderPSAConfig() string {
	return psaConfigYAML
}

// PlanNamespacePSA builds the deterministic ordered list of Namespace PSA labels.
// kube-system is always placed first so bootstrap can label it before installing CNI,
// berth-system is always included as restricted, and remaining configured namespaces
// follow in sorted lexicographic order.
func PlanNamespacePSA(spec *config.ClusterSpec) ([]NamespacePSALabels, error) {
	if err := validateSpec(spec); err != nil {
		return nil, err
	}

	others := map[string]NamespacePSALabels{
		NamespaceBerthSystem: newNamespacePSA(NamespaceBerthSystem, config.PSALevelRestricted),
	}
	for _, entry := range spec.Security.NamespacePSA {
		if entry.Name == NamespaceKubeSystem {
			continue
		}
		if entry.Name == NamespaceBerthSystem && entry.Enforce != config.PSALevelRestricted {
			return nil, fmt.Errorf("security.namespacePSA (%s): enforce %q must be %q",
				NamespaceBerthSystem, entry.Enforce, config.PSALevelRestricted)
		}
		others[entry.Name] = NamespacePSALabels{
			Namespace: entry.Name,
			Enforce:   entry.Enforce,
			Warn:      entry.Warn,
			Audit:     entry.Audit,
			Version:   PSAVersionLatest,
		}
	}

	names := make([]string, 0, len(others))
	for name := range others {
		names = append(names, name)
	}
	slices.Sort(names)

	plan := make([]NamespacePSALabels, 0, len(names)+1)
	plan = append(plan, newNamespacePSA(NamespaceKubeSystem, config.PSALevelPrivileged))
	for _, name := range names {
		plan = append(plan, others[name])
	}
	return plan, nil
}

func newNamespacePSA(namespace, enforce string) NamespacePSALabels {
	return NamespacePSALabels{
		Namespace: namespace,
		Enforce:   enforce,
		Warn:      config.PSALevelRestricted,
		Audit:     config.PSALevelRestricted,
		Version:   PSAVersionLatest,
	}
}

// RenderNamespacePSAManifest renders a single Server-Side Apply Namespace manifest
// containing only metadata.name and Pod Security Admission labels.
func RenderNamespacePSAManifest(entry NamespacePSALabels) (string, error) {
	if err := validateNamespacePSAEntry(entry); err != nil {
		return "", err
	}
	return marshalYAMLDocuments(namespaceDocForEntry(entry))
}

// RenderNamespacePSAManifests renders the ordered multi-document Namespace SSA
// manifests for every namespace returned by PlanNamespacePSA.
func RenderNamespacePSAManifests(spec *config.ClusterSpec) (string, error) {
	plan, err := PlanNamespacePSA(spec)
	if err != nil {
		return "", err
	}
	docs := make([]any, 0, len(plan))
	for _, entry := range plan {
		docs = append(docs, namespaceDocForEntry(entry))
	}
	return marshalYAMLDocuments(docs...)
}

func namespaceDocForEntry(entry NamespacePSALabels) namespaceDoc {
	return namespaceDoc{
		APIVersion: "v1",
		Kind:       "Namespace",
		Metadata: namespaceMetaDoc{
			Name:   entry.Namespace,
			Labels: entry.Labels(),
		},
	}
}

func validateNamespacePSAEntry(entry NamespacePSALabels) error {
	if !isDNS1123Label(entry.Namespace) {
		return fmt.Errorf("namespace %q must be a valid DNS-1123 label", entry.Namespace)
	}
	switch entry.Enforce {
	case config.PSALevelPrivileged, config.PSALevelBaseline, config.PSALevelRestricted:
	default:
		return fmt.Errorf("namespace %q enforce %q must be privileged, baseline, or restricted", entry.Namespace, entry.Enforce)
	}
	if entry.Warn != config.PSALevelRestricted {
		return fmt.Errorf("namespace %q warn %q must be %q", entry.Namespace, entry.Warn, config.PSALevelRestricted)
	}
	if entry.Audit != config.PSALevelRestricted {
		return fmt.Errorf("namespace %q audit %q must be %q", entry.Namespace, entry.Audit, config.PSALevelRestricted)
	}
	if entry.Namespace == NamespaceKubeSystem && entry.Enforce != config.PSALevelPrivileged {
		return fmt.Errorf("namespace %q enforce %q must be %q", NamespaceKubeSystem, entry.Enforce, config.PSALevelPrivileged)
	}
	if entry.Namespace == NamespaceBerthSystem && entry.Enforce != config.PSALevelRestricted {
		return fmt.Errorf("namespace %q enforce %q must be %q", NamespaceBerthSystem, entry.Enforce, config.PSALevelRestricted)
	}
	return nil
}

func validateSpec(spec *config.ClusterSpec) error {
	if spec == nil {
		return errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return fmt.Errorf("invalid cluster spec: %w", err)
	}
	return nil
}

func marshalYAMLDocuments(docs ...any) (string, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	for _, doc := range docs {
		if err := enc.Encode(doc); err != nil {
			_ = enc.Close()
			return "", fmt.Errorf("encode YAML document: %w", err)
		}
	}
	if err := enc.Close(); err != nil {
		return "", fmt.Errorf("close YAML encoder: %w", err)
	}
	return buf.String(), nil
}

// celStringLiteral validates that s contains only safe printable ASCII without
// CEL quote or escape delimiters, returning a single-quoted CEL string literal.
func celStringLiteral(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", errors.New("CEL string literal contains invalid UTF-8")
	}
	for _, r := range s {
		if r < 0x20 || r >= 0x7f {
			return "", fmt.Errorf("CEL string literal %q contains control or non-ASCII character", s)
		}
		if r == '\'' || r == '"' || r == '\\' || r == '`' {
			return "", fmt.Errorf("CEL string literal %q contains unsafe character %q", s, r)
		}
	}
	return "'" + s + "'", nil
}

func celStringList(items []string) (string, error) {
	if len(items) == 0 {
		return "", errors.New("CEL string list must not be empty")
	}
	quoted := make([]string, 0, len(items))
	for _, item := range items {
		lit, err := celStringLiteral(item)
		if err != nil {
			return "", err
		}
		quoted = append(quoted, lit)
	}
	return "[" + strings.Join(quoted, ", ") + "]", nil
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
