package security

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"berth.io/berth/internal/config"
)

const (
	// ServiceExposurePolicyName is the ValidatingAdmissionPolicy and Binding name
	// enforcing ClusterSpec network.exposedServices[] Service boundaries.
	ServiceExposurePolicyName = "berth-service-exposure"
	// ExposureLabelKey is the label required on approved LoadBalancer Services.
	ExposureLabelKey = "berth.io/exposure"
	// ExposureLabelValue is the required value for ExposureLabelKey.
	ExposureLabelValue = "true"
	// CiliumLBIPAMAnnotation is the canonical Cilium LB-IPAM VIP pinning annotation.
	CiliumLBIPAMAnnotation = "lbipam.cilium.io/ips"

	admissionRegistrationAPIVersion = "admissionregistration.k8s.io/v1"
)

type admissionPolicyDoc struct {
	APIVersion string              `yaml:"apiVersion"`
	Kind       string              `yaml:"kind"`
	Metadata   objectNameMetaDoc   `yaml:"metadata"`
	Spec       admissionPolicySpec `yaml:"spec"`
}

type admissionBindingDoc struct {
	APIVersion string               `yaml:"apiVersion"`
	Kind       string               `yaml:"kind"`
	Metadata   objectNameMetaDoc    `yaml:"metadata"`
	Spec       admissionBindingSpec `yaml:"spec"`
}

type objectNameMetaDoc struct {
	Name string `yaml:"name"`
}

type admissionPolicySpec struct {
	FailurePolicy    string               `yaml:"failurePolicy"`
	MatchConstraints matchConstraintsSpec `yaml:"matchConstraints"`
	MatchConditions  []matchConditionSpec `yaml:"matchConditions,omitempty"`
	Variables        []celVariableSpec    `yaml:"variables,omitempty"`
	Validations      []celValidationSpec  `yaml:"validations"`
}

type matchConstraintsSpec struct {
	ResourceRules []resourceRuleSpec `yaml:"resourceRules"`
}

type resourceRuleSpec struct {
	APIGroups   []string `yaml:"apiGroups"`
	APIVersions []string `yaml:"apiVersions"`
	Operations  []string `yaml:"operations"`
	Resources   []string `yaml:"resources"`
	Scope       string   `yaml:"scope,omitempty"`
}

type matchConditionSpec struct {
	Name       string `yaml:"name"`
	Expression string `yaml:"expression"`
}

type celVariableSpec struct {
	Name       string `yaml:"name"`
	Expression string `yaml:"expression"`
}

type celValidationSpec struct {
	Expression string `yaml:"expression"`
	Message    string `yaml:"message"`
}

type admissionBindingSpec struct {
	PolicyName        string   `yaml:"policyName"`
	ValidationActions []string `yaml:"validationActions"`
}

// RenderServiceExposureVAP renders the multi-document YAML containing the inline-CEL
// berth-service-exposure ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding.
func RenderServiceExposureVAP(spec *config.ClusterSpec) (string, error) {
	if err := validateSpec(spec); err != nil {
		return "", err
	}

	vars, allowedNames, err := buildServiceExposureVariables(spec.Network.ExposedServices)
	if err != nil {
		return "", err
	}

	policy := admissionPolicyDoc{
		APIVersion: admissionRegistrationAPIVersion,
		Kind:       "ValidatingAdmissionPolicy",
		Metadata:   objectNameMetaDoc{Name: ServiceExposurePolicyName},
		Spec: admissionPolicySpec{
			FailurePolicy:    "Fail",
			MatchConstraints: buildServiceExposureMatchConstraints(),
			MatchConditions:  buildServiceExposureMatchConditions(),
			Variables:        vars,
			Validations:      buildServiceExposureValidations(allowedNames),
		},
	}

	binding := admissionBindingDoc{
		APIVersion: admissionRegistrationAPIVersion,
		Kind:       "ValidatingAdmissionPolicyBinding",
		Metadata:   objectNameMetaDoc{Name: ServiceExposurePolicyName},
		Spec: admissionBindingSpec{
			PolicyName:        ServiceExposurePolicyName,
			ValidationActions: []string{"Deny"},
		},
	}

	return marshalYAMLDocuments(policy, binding)
}

func buildServiceExposureMatchConstraints() matchConstraintsSpec {
	return matchConstraintsSpec{
		ResourceRules: []resourceRuleSpec{
			{
				APIGroups:   []string{""},
				APIVersions: []string{"v1"},
				Operations:  []string{"CREATE", "UPDATE"},
				Resources:   []string{"services"},
				Scope:       "Namespaced",
			},
		},
	}
}

func buildServiceExposureMatchConditions() []matchConditionSpec {
	// Guard UPDATE checks with request.operation == 'CREATE' first so CREATE
	// never dereferences null oldObject under failurePolicy: Fail, and compare
	// only security-relevant Service fields to keep static CEL cost bounded.
	return []matchConditionSpec{
		{
			Name: "create-or-spec-metadata-change",
			Expression: "request.operation == 'CREATE' || " +
				"object.spec.?type != oldObject.spec.?type || " +
				"object.spec.?ports != oldObject.spec.?ports || " +
				"object.spec.?selector != oldObject.spec.?selector || " +
				"object.spec.?externalIPs != oldObject.spec.?externalIPs || " +
				"object.spec.?loadBalancerIP != oldObject.spec.?loadBalancerIP || " +
				"object.spec.?loadBalancerClass != oldObject.spec.?loadBalancerClass || " +
				"object.spec.?allocateLoadBalancerNodePorts != oldObject.spec.?allocateLoadBalancerNodePorts || " +
				"object.spec.?externalTrafficPolicy != oldObject.spec.?externalTrafficPolicy || " +
				"object.metadata.?labels != oldObject.metadata.?labels || " +
				"object.metadata.?annotations != oldObject.metadata.?annotations",
		},
	}
}

func buildServiceExposureVariables(svcs []config.ExposedServiceSpec) ([]celVariableSpec, []string, error) {
	vars := []celVariableSpec{
		{Name: "labels", Expression: "object.metadata.?labels.orValue({})"},
		{Name: "annotations", Expression: "object.metadata.?annotations.orValue({})"},
		{Name: "svcType", Expression: "object.spec.?type.orValue('ClusterIP')"},
		{Name: "ports", Expression: "object.spec.?ports.orValue([])"},
		{Name: "externalIPs", Expression: "object.spec.?externalIPs.orValue([])"},
		{Name: "loadBalancerIP", Expression: "object.spec.?loadBalancerIP.orValue('')"},
		{Name: "loadBalancerClass", Expression: "object.spec.?loadBalancerClass.orValue('')"},
		{Name: "selector", Expression: "object.spec.?selector.orValue({})"},
		{Name: "allocateNodePorts", Expression: "object.spec.?allocateLoadBalancerNodePorts.orValue(true)"},
		{Name: "externalTrafficPolicy", Expression: "object.spec.?externalTrafficPolicy.orValue('')"},
		{
			Name: "isExposed",
			Expression: "variables.svcType == 'LoadBalancer' || " +
				"('" + ExposureLabelKey + "' in variables.labels) || " +
				"('" + CiliumLBIPAMAnnotation + "' in variables.annotations)",
		},
	}

	if len(svcs) == 0 {
		return vars, nil, nil
	}

	sorted := slices.Clone(svcs)
	slices.SortFunc(sorted, func(a, b config.ExposedServiceSpec) int {
		if c := cmp.Compare(a.BackendNamespace, b.BackendNamespace); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})

	allowedNames := make([]string, 0, len(sorted))
	for i := range sorted {
		expr, err := buildAllowedServiceExpr(&sorted[i])
		if err != nil {
			return nil, nil, fmt.Errorf("exposed service %q: %w", sorted[i].Name, err)
		}
		varName := "allowedSvc" + strconv.Itoa(i)
		vars = append(vars, celVariableSpec{Name: varName, Expression: expr})
		allowedNames = append(allowedNames, "variables."+varName)
	}
	return vars, allowedNames, nil
}

func buildAllowedServiceExpr(svc *config.ExposedServiceSpec) (string, error) {
	nsLit, err := celStringLiteral(svc.BackendNamespace)
	if err != nil {
		return "", fmt.Errorf("backendNamespace: %w", err)
	}
	nameLit, err := celStringLiteral(svc.Name)
	if err != nil {
		return "", fmt.Errorf("name: %w", err)
	}
	vipLit, err := celStringLiteral(svc.VIP)
	if err != nil {
		return "", fmt.Errorf("vip: %w", err)
	}
	selectorMap, err := buildCELStringMap(svc.Selector)
	if err != nil {
		return "", fmt.Errorf("selector: %w", err)
	}
	portsExpr, err := buildAllowedPortsExpr(svc.Ports)
	if err != nil {
		return "", fmt.Errorf("ports: %w", err)
	}

	parts := []string{
		"request.namespace == " + nsLit,
		"object.metadata.?name.orValue('') == " + nameLit,
		"variables.annotations[?'" + CiliumLBIPAMAnnotation + "'].orValue('') == " + vipLit,
		"has(object.spec.selector) && variables.selector == " + selectorMap,
		portsExpr,
	}
	return strings.Join(parts, " && "), nil
}

func buildCELStringMap(m map[string]string) (string, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	entries := make([]string, 0, len(keys))
	for _, k := range keys {
		kLit, err := celStringLiteral(k)
		if err != nil {
			return "", fmt.Errorf("key: %w", err)
		}
		vLit, err := celStringLiteral(m[k])
		if err != nil {
			return "", fmt.Errorf("value for %q: %w", k, err)
		}
		entries = append(entries, kLit+": "+vLit)
	}
	return "{" + strings.Join(entries, ", ") + "}", nil
}

func buildAllowedPortsExpr(ports []config.ServicePortSpec) (string, error) {
	if len(ports) == 0 {
		return "", errors.New("exposed service must declare at least one port")
	}
	sorted := slices.Clone(ports)
	slices.SortFunc(sorted, func(a, b config.ServicePortSpec) int {
		if c := cmp.Compare(a.Port, b.Port); c != 0 {
			return c
		}
		return cmp.Compare(a.Protocol, b.Protocol)
	})

	predicates := make([]string, 0, len(sorted))
	for _, p := range sorted {
		targetLit, err := celStringLiteral(p.TargetPort)
		if err != nil {
			return "", fmt.Errorf("targetPort: %w", err)
		}
		protoLit, err := celStringLiteral(p.Protocol)
		if err != nil {
			return "", fmt.Errorf("protocol: %w", err)
		}
		pred := "(p.port == " + strconv.Itoa(p.Port) +
			" && (has(p.targetPort) ? string(p.targetPort) : string(p.port)) == " + targetLit +
			" && p.?protocol.orValue('TCP') == " + protoLit + ")"
		predicates = append(predicates, pred)
	}

	clauses := []string{
		"size(variables.ports) == " + strconv.Itoa(len(sorted)),
		"variables.ports.all(p, " + strings.Join(predicates, " || ") + ")",
	}
	// When multiple ports are declared, verify every expected port appears so a
	// Service cannot duplicate one approved entry to satisfy the count check.
	if len(predicates) > 1 {
		for _, pred := range predicates {
			clauses = append(clauses, "variables.ports.exists(p, "+pred+")")
		}
	}
	return strings.Join(clauses, " && "), nil
}

func buildServiceExposureValidations(allowedNames []string) []celValidationSpec {
	validations := baseServiceExposureValidations()
	if len(allowedNames) == 0 {
		return append(validations, celValidationSpec{
			Expression: "!variables.isExposed",
			Message:    "LoadBalancer Services and exposure markers are denied because no network.exposedServices are configured",
		})
	}

	return append(validations,
		celValidationSpec{
			Expression: "!variables.isExposed || (" +
				"variables.svcType == 'LoadBalancer' && " +
				"variables.labels[?'" + ExposureLabelKey + "'].orValue('') == '" + ExposureLabelValue + "' && " +
				"variables.allocateNodePorts == false && " +
				"variables.externalTrafficPolicy == 'Cluster')",
			Message: "Exposed Services must use type LoadBalancer, label berth.io/exposure=true, allocateLoadBalancerNodePorts=false, and externalTrafficPolicy=Cluster",
		},
		celValidationSpec{
			Expression: "!variables.isExposed || (" + strings.Join(allowedNames, " || ") + ")",
			Message:    "Exposed Service does not match any approved ClusterSpec network.exposedServices entry",
		},
	)
}

func baseServiceExposureValidations() []celValidationSpec {
	return []celValidationSpec{
		{
			Expression: "variables.svcType != 'NodePort'",
			Message:    "Service type NodePort is prohibited",
		},
		{
			Expression: "size(variables.externalIPs) == 0",
			Message:    "Service spec.externalIPs is prohibited",
		},
		{
			Expression: "variables.loadBalancerIP == ''",
			Message:    "Service spec.loadBalancerIP is prohibited; pin VIPs via lbipam.cilium.io/ips on an approved exposedService",
		},
		{
			Expression: "!has(object.spec.loadBalancerClass) && variables.loadBalancerClass == ''",
			Message:    "Service spec.loadBalancerClass must be unset",
		},
		{
			Expression: "!has(object.spec.ports) || object.spec.ports.all(p, !has(p.nodePort) || p.nodePort == 0)",
			Message:    "Service spec.ports[*].nodePort must be unset or 0",
		},
		{
			Expression: "!('io.cilium/lb-ipam-ips' in variables.annotations)",
			Message:    "Legacy annotation io.cilium/lb-ipam-ips is prohibited; use lbipam.cilium.io/ips",
		},
		{
			Expression: "!('lbipam.cilium.io/sharing-key' in variables.annotations) && " +
				"!('lbipam.cilium.io/sharing-cross-namespace' in variables.annotations) && " +
				"!('io.cilium/lb-ipam-sharing-key' in variables.annotations) && " +
				"!('io.cilium/lb-ipam-sharing-cross-namespace' in variables.annotations)",
			Message: "Cilium LB-IPAM sharing annotations are prohibited",
		},
	}
}
