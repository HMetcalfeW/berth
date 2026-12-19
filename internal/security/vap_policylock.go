package security

import (
	"fmt"
	"slices"

	"berth.io/berth/internal/config"
)

const (
	// PolicyLockPolicyName is the ValidatingAdmissionPolicy and Binding name
	// locking cluster-wide policies, locked-namespace policies, and namespace PSA labels.
	PolicyLockPolicyName = "berth-policy-lock"
	// OperatorUsername is the canonical berth operator X.509 CN.
	OperatorUsername = "berth-operator"
	// OperatorGroup is the canonical berth operator X.509 organization group.
	OperatorGroup = "berth:operators"
	// NamespaceControllerUsername is the Kubernetes namespace teardown controller SA.
	NamespaceControllerUsername = "system:serviceaccount:kube-system:namespace-controller"
)

// LockedNamespaces returns the deduplicated, lexicographically sorted union of
// namespaces protected by berth-policy-lock: berth-system, kube-system, every
// exposed service backendNamespace, and security.policyLock.extraNamespaces.
func LockedNamespaces(spec *config.ClusterSpec) ([]string, error) {
	if err := validateSpec(spec); err != nil {
		return nil, err
	}

	seen := map[string]struct{}{
		NamespaceBerthSystem: {},
		NamespaceKubeSystem:  {},
	}
	for i := range spec.Network.ExposedServices {
		seen[spec.Network.ExposedServices[i].BackendNamespace] = struct{}{}
	}
	for _, ns := range spec.Security.PolicyLock.ExtraNamespaces {
		seen[ns] = struct{}{}
	}

	out := make([]string, 0, len(seen))
	for ns := range seen {
		out = append(out, ns)
	}
	slices.Sort(out)
	return out, nil
}

// RenderPolicyLockVAP renders the multi-document YAML containing the inline-CEL
// berth-policy-lock ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding
// with zero ConfigMap indirection and status subresources excluded.
// Protection of berth-service-exposure and berth-policy-lock themselves is
// enforced by operator-only admissionregistration.k8s.io RBAC because Kubernetes's
// ValidatingAdmissionPolicy plugin exempts admission policies and bindings from
// VAP evaluation to prevent lockouts.
func RenderPolicyLockVAP(spec *config.ClusterSpec) (string, error) {
	lockedNS, err := LockedNamespaces(spec)
	if err != nil {
		return "", err
	}
	protectedNS := protectedNamespaceObjects(spec, lockedNS)

	vars, err := buildPolicyLockVariables(lockedNS, protectedNS, spec.Security.PolicyLock.AllowedSubjects)
	if err != nil {
		return "", err
	}

	policy := admissionPolicyDoc{
		APIVersion: admissionRegistrationAPIVersion,
		Kind:       "ValidatingAdmissionPolicy",
		Metadata:   objectNameMetaDoc{Name: PolicyLockPolicyName},
		Spec: admissionPolicySpec{
			FailurePolicy:    "Fail",
			MatchConstraints: buildPolicyLockMatchConstraints(),
			// Belt-and-suspenders guard so /status or /finalize subresources are never locked.
			MatchConditions: []matchConditionSpec{
				{
					Name:       "main-resource-only",
					Expression: "request.subResource == ''",
				},
			},
			Variables: vars,
			Validations: []celValidationSpec{
				{
					Expression: "!variables.isLockedTarget || variables.isAuthorized",
					Message:    "Mutations to locked network policies and protected namespaces require berth-operator (group berth:operators), system:masters, or an explicitly allowed subject",
				},
			},
		},
	}

	binding := admissionBindingDoc{
		APIVersion: admissionRegistrationAPIVersion,
		Kind:       "ValidatingAdmissionPolicyBinding",
		Metadata:   objectNameMetaDoc{Name: PolicyLockPolicyName},
		Spec: admissionBindingSpec{
			PolicyName:        PolicyLockPolicyName,
			ValidationActions: []string{"Deny"},
		},
	}

	return marshalYAMLDocuments(policy, binding)
}

func protectedNamespaceObjects(spec *config.ClusterSpec, lockedNS []string) []string {
	seen := make(map[string]struct{}, len(lockedNS)+len(spec.Security.NamespacePSA))
	for _, ns := range lockedNS {
		seen[ns] = struct{}{}
	}
	for _, entry := range spec.Security.NamespacePSA {
		seen[entry.Name] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for ns := range seen {
		out = append(out, ns)
	}
	slices.Sort(out)
	return out
}

func buildPolicyLockMatchConstraints() matchConstraintsSpec {
	ops := []string{"CREATE", "UPDATE", "DELETE"}
	// Operator-only RBAC enforces protection of berth-service-exposure and
	// berth-policy-lock; Kubernetes's VAP plugin unconditionally exempts
	// ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding objects.
	return matchConstraintsSpec{
		ResourceRules: []resourceRuleSpec{
			{
				APIGroups:   []string{"cilium.io"},
				APIVersions: []string{"v2", "v2alpha1"},
				Operations:  ops,
				Resources: []string{
					"ciliumclusterwidenetworkpolicies",
					"ciliumloadbalancerippools",
					"ciliumclusterwideenvoyconfigs",
					"ciliumegressgatewaypolicies",
					"ciliumcidrgroups",
				},
				Scope: "Cluster",
			},
			{
				APIGroups:   []string{""},
				APIVersions: []string{"v1"},
				Operations:  ops,
				Resources:   []string{"namespaces"},
				Scope:       "Cluster",
			},
			{
				APIGroups:   []string{"cilium.io"},
				APIVersions: []string{"v2", "v2alpha1"},
				Operations:  ops,
				Resources: []string{
					"ciliumnetworkpolicies",
					"ciliumenvoyconfigs",
				},
				Scope: "Namespaced",
			},
			{
				APIGroups:   []string{"networking.k8s.io"},
				APIVersions: []string{"v1"},
				Operations:  ops,
				Resources:   []string{"networkpolicies"},
				Scope:       "Namespaced",
			},
		},
	}
}

func buildPolicyLockVariables(lockedNS, protectedNS, allowedSubjects []string) ([]celVariableSpec, error) {
	lockedNSList, err := celStringList(lockedNS)
	if err != nil {
		return nil, fmt.Errorf("lockedNamespaces: %w", err)
	}
	protectedNSList, err := celStringList(protectedNS)
	if err != nil {
		return nil, fmt.Errorf("protectedNamespaces: %w", err)
	}

	vars := []celVariableSpec{
		{Name: "lockedNamespaces", Expression: lockedNSList},
		{Name: "protectedNamespaces", Expression: protectedNSList},
		{
			Name: "isClusterCiliumPolicy",
			Expression: "request.resource.group == 'cilium.io' && request.resource.resource in " +
				"['ciliumclusterwidenetworkpolicies', 'ciliumloadbalancerippools', " +
				"'ciliumclusterwideenvoyconfigs', 'ciliumegressgatewaypolicies', 'ciliumcidrgroups']",
		},
		{
			Name: "isLockedNamespaceObject",
			Expression: "request.resource.group == '' && request.resource.resource == 'namespaces' && " +
				"(request.name in variables.protectedNamespaces || " +
				"(object != null && object.metadata.?name.orValue('') in variables.protectedNamespaces) || " +
				"(oldObject != null && oldObject.metadata.?name.orValue('') in variables.protectedNamespaces))",
		},
		{
			Name: "isLockedNamespacedPolicy",
			Expression: "request.namespace in variables.lockedNamespaces && (" +
				"(request.resource.group == 'cilium.io' && request.resource.resource in ['ciliumnetworkpolicies', 'ciliumenvoyconfigs']) || " +
				"(request.resource.group == 'networking.k8s.io' && request.resource.resource == 'networkpolicies'))",
		},
		{
			Name: "isLockedTarget",
			Expression: "variables.isClusterCiliumPolicy || " +
				"variables.isLockedNamespaceObject || variables.isLockedNamespacedPolicy",
		},
	}

	authVars, err := buildPolicyLockAuthVariables(allowedSubjects)
	if err != nil {
		return nil, err
	}
	return append(vars, authVars...), nil
}

func buildPolicyLockAuthVariables(allowedSubjects []string) ([]celVariableSpec, error) {
	authExpr := "(request.userInfo.username == '" + OperatorUsername + "' && ('" + OperatorGroup + "' in request.userInfo.?groups.orValue([]))) || " +
		"('system:masters' in request.userInfo.?groups.orValue([])) || " +
		"(request.operation == 'DELETE' && request.userInfo.username == '" + NamespaceControllerUsername + "' && !variables.isClusterCiliumPolicy)"

	if len(allowedSubjects) == 0 {
		return []celVariableSpec{{Name: "isAuthorized", Expression: authExpr}}, nil
	}

	sorted := slices.Clone(allowedSubjects)
	slices.Sort(sorted)
	subjList, err := celStringList(sorted)
	if err != nil {
		return nil, fmt.Errorf("allowedSubjects: %w", err)
	}
	authExpr += " || (request.userInfo.username in variables.allowedSubjects)"
	return []celVariableSpec{
		{Name: "allowedSubjects", Expression: subjList},
		{Name: "isAuthorized", Expression: authExpr},
	}, nil
}
