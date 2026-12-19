package distro

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	auditAPIVersion = "audit.k8s.io/v1"
	auditKind       = "Policy"
)

var (
	auditGroupPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	auditResSegRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
)

type auditPolicyDoc struct {
	APIVersion string            `yaml:"apiVersion"`
	Kind       string            `yaml:"kind"`
	OmitStages []string          `yaml:"omitStages,omitempty"`
	Rules      []auditPolicyRule `yaml:"rules"`
}

type auditPolicyRule struct {
	Level           string                `yaml:"level"`
	Users           []string              `yaml:"users,omitempty"`
	UserGroups      []string              `yaml:"userGroups,omitempty"`
	Verbs           []string              `yaml:"verbs,omitempty"`
	Resources       []auditGroupResources `yaml:"resources,omitempty"`
	Namespaces      []string              `yaml:"namespaces,omitempty"`
	NonResourceURLs []string              `yaml:"nonResourceURLs,omitempty"`
	OmitStages      []string              `yaml:"omitStages,omitempty"`
}

type auditGroupResources struct {
	Group         string   `yaml:"group"`
	Resources     []string `yaml:"resources,omitempty"`
	ResourceNames []string `yaml:"resourceNames,omitempty"`
}

// RenderAuditPolicy renders the ordered split audit.k8s.io/v1 policy for
// /etc/rancher/k3s/audit-policy.yaml with zero request/response body capture.
func RenderAuditPolicy() (string, error) {
	doc := auditPolicyDoc{
		APIVersion: auditAPIVersion,
		Kind:       auditKind,
		OmitStages: []string{"RequestReceived"},
		Rules: []auditPolicyRule{
			// Rule 1a: Non-resource health and telemetry probes only (never combined with resources).
			{
				Level: "None",
				NonResourceURLs: []string{
					"/healthz*",
					"/livez*",
					"/readyz*",
					"/version",
					"/metrics",
				},
			},
			// Rule 1b: High-churn coordination leases, core events, and */status subresources
			// across explicit API groups (kube-apiserver rejects wildcard group "*").
			{
				Level: "None",
				Resources: []auditGroupResources{
					{Group: "coordination.k8s.io", Resources: []string{"leases", "*/status"}},
					{Group: "", Resources: []string{"events", "*/status"}},
					{Group: "events.k8s.io", Resources: []string{"events"}},
					{Group: "apps", Resources: []string{"*/status"}},
					{Group: "batch", Resources: []string{"*/status"}},
					{Group: "networking.k8s.io", Resources: []string{"*/status"}},
					{Group: "cilium.io", Resources: []string{"*/status"}},
					{Group: "gateway.networking.k8s.io", Resources: []string{"*/status"}},
					{Group: "discovery.k8s.io", Resources: []string{"*/status"}},
					{Group: "policy", Resources: []string{"*/status"}},
					{Group: "autoscaling", Resources: []string{"*/status"}},
				},
			},
			// Rule 1c: Routine endpointslice controller churn.
			{
				Level: "None",
				Users: []string{"system:serviceaccount:kube-system:endpointslice-controller"},
				Resources: []auditGroupResources{
					{Group: "discovery.k8s.io", Resources: []string{"endpointslices"}},
				},
			},
			// Rule 2: Metadata for ALL verbs on sensitive credentials, tokens, RBAC, and admission configs.
			{
				Level: "Metadata",
				Resources: []auditGroupResources{
					{Group: "", Resources: []string{"secrets", "serviceaccounts/token"}},
					{Group: "authentication.k8s.io", Resources: []string{"tokenreviews"}},
					{Group: "rbac.authorization.k8s.io", Resources: []string{"roles", "rolebindings", "clusterroles", "clusterrolebindings"}},
					{Group: "admissionregistration.k8s.io", Resources: []string{
						"validatingadmissionpolicies",
						"validatingadmissionpolicybindings",
						"mutatingadmissionpolicies",
						"mutatingadmissionpolicybindings",
						"validatingwebhookconfigurations",
						"mutatingwebhookconfigurations",
					}},
				},
			},
			// Rule 3: Metadata for all remaining state-mutating verbs.
			{
				Level: "Metadata",
				Verbs: []string{"create", "update", "patch", "delete", "deletecollection"},
			},
			// Rule 4a: Suppress read-only controller-manager and scheduler watches/reads.
			{
				Level: "None",
				Verbs: []string{"get", "list", "watch"},
				Users: []string{"system:kube-controller-manager", "system:kube-scheduler"},
			},
			// Rule 4b: Suppress read-only node and kube-system service account reads.
			{
				Level:      "None",
				Verbs:      []string{"get", "list", "watch"},
				UserGroups: []string{"system:nodes", "system:serviceaccounts:kube-system"},
			},
			// Rule 5: Metadata catch-all (zero bodies).
			{
				Level: "Metadata",
			},
		},
	}

	return marshalYAMLDoc(doc)
}

// ValidateAuditPolicy checks that raw is a single valid audit.k8s.io/v1 Policy
// conforming to Kubernetes audit/validation rules and berth's zero-body invariant.
func ValidateAuditPolicy(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("audit policy must not be empty")
	}
	var doc auditPolicyDoc
	dec := yaml.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("decode audit policy YAML: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("audit policy must contain exactly one YAML document")
	}
	if doc.APIVersion != auditAPIVersion {
		return fmt.Errorf("audit policy apiVersion %q must be %q", doc.APIVersion, auditAPIVersion)
	}
	if doc.Kind != auditKind {
		return fmt.Errorf("audit policy kind %q must be %q", doc.Kind, auditKind)
	}
	if err := validateAuditStages(doc.OmitStages); err != nil {
		return fmt.Errorf("omitStages: %w", err)
	}
	if len(doc.Rules) == 0 {
		return errors.New("audit policy must define at least one rule")
	}
	for i, rule := range doc.Rules {
		if err := validateAuditRule(i, rule); err != nil {
			return err
		}
	}
	last := doc.Rules[len(doc.Rules)-1]
	if last.Level != "Metadata" || !isCatchAllAuditRule(last) {
		return errors.New("final audit rule must be an unfiltered Metadata catch-all")
	}
	return nil
}

func validateAuditRule(idx int, rule auditPolicyRule) error {
	switch rule.Level {
	case "None", "Metadata":
	default:
		return fmt.Errorf("rules[%d].level %q must be None or Metadata (body logging prohibited)", idx, rule.Level)
	}
	if err := validateAuditStages(rule.OmitStages); err != nil {
		return fmt.Errorf("rules[%d].omitStages: %w", idx, err)
	}
	if len(rule.NonResourceURLs) > 0 && (len(rule.Resources) > 0 || len(rule.Namespaces) > 0) {
		return fmt.Errorf("rules[%d]: nonResourceURLs cannot be combined with resources or namespaces", idx)
	}
	for j, u := range rule.NonResourceURLs {
		if err := validateNonResourceURL(u); err != nil {
			return fmt.Errorf("rules[%d].nonResourceURLs[%d]: %w", idx, j, err)
		}
	}
	for j, gr := range rule.Resources {
		if err := validateAuditGroupResources(gr); err != nil {
			return fmt.Errorf("rules[%d].resources[%d]: %w", idx, j, err)
		}
	}
	return nil
}

func validateAuditStages(stages []string) error {
	for _, st := range stages {
		switch st {
		case "RequestReceived", "ResponseStarted", "ResponseComplete", "Panic":
		default:
			return fmt.Errorf("unsupported audit stage %q", st)
		}
	}
	return nil
}

func validateNonResourceURL(u string) error {
	if !strings.HasPrefix(u, "/") {
		return fmt.Errorf("%q must start with '/'", u)
	}
	if star := strings.IndexByte(u, '*'); star != -1 && star != len(u)-1 {
		return fmt.Errorf("%q wildcard '*' is only permitted at the end", u)
	}
	return nil
}

func validateAuditGroupResources(gr auditGroupResources) error {
	if gr.Group != "" && !auditGroupPattern.MatchString(gr.Group) {
		return fmt.Errorf("invalid API group %q", gr.Group)
	}
	if len(gr.ResourceNames) > 0 && len(gr.Resources) == 0 {
		return errors.New("resourceNames requires non-empty resources")
	}
	for _, res := range gr.Resources {
		if err := validateAuditResourceEntry(res); err != nil {
			return err
		}
	}
	return nil
}

func validateAuditResourceEntry(res string) error {
	if res == "" {
		return errors.New("resource entry must not be empty")
	}
	if res == "*" {
		return nil
	}
	if strings.HasPrefix(res, "/") || strings.HasSuffix(res, "/") {
		return fmt.Errorf("resource %q must not begin or end with '/'", res)
	}
	parts := strings.Split(res, "/")
	if len(parts) > 2 {
		return fmt.Errorf("resource %q must have at most one '/' subresource separator", res)
	}
	base := parts[0]
	if base != "*" && !auditResSegRe.MatchString(base) {
		return fmt.Errorf("resource %q has invalid resource name %q", res, base)
	}
	if len(parts) == 2 {
		sub := parts[1]
		if sub != "*" && !auditResSegRe.MatchString(sub) {
			return fmt.Errorf("resource %q has invalid subresource %q", res, sub)
		}
	}
	return nil
}

func isCatchAllAuditRule(r auditPolicyRule) bool {
	return len(r.Users) == 0 &&
		len(r.UserGroups) == 0 &&
		len(r.Verbs) == 0 &&
		len(r.Resources) == 0 &&
		len(r.Namespaces) == 0 &&
		len(r.NonResourceURLs) == 0
}
