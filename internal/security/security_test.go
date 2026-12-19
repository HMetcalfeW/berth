package security

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/config"
)

type admissionConfigYAML struct {
	APIVersion string                `yaml:"apiVersion"`
	Kind       string                `yaml:"kind"`
	Plugins    []admissionPluginYAML `yaml:"plugins"`
}

type admissionPluginYAML struct {
	Name          string                `yaml:"name"`
	Configuration podSecurityConfigYAML `yaml:"configuration"`
}

type podSecurityConfigYAML struct {
	APIVersion string                `yaml:"apiVersion"`
	Kind       string                `yaml:"kind"`
	Defaults   map[string]string     `yaml:"defaults"`
	Exemptions podSecurityExemptYAML `yaml:"exemptions"`
}

type podSecurityExemptYAML struct {
	Usernames      []string `yaml:"usernames"`
	RuntimeClasses []string `yaml:"runtimeClasses"`
	Namespaces     []string `yaml:"namespaces"`
}

func decodeAllYAMLNodes(t *testing.T, raw string) []*yaml.Node {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(raw))
	var docs []*yaml.Node
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		docs = append(docs, &node)
	}
	return docs
}

func decodeVAPPair(t *testing.T, raw string) (admissionPolicyDoc, admissionBindingDoc) {
	t.Helper()
	nodes := decodeAllYAMLNodes(t, raw)
	require.Len(t, nodes, 2, "expected ValidatingAdmissionPolicy + ValidatingAdmissionPolicyBinding")

	var policy admissionPolicyDoc
	require.NoError(t, decodeStrictNode(nodes[0], &policy))
	var binding admissionBindingDoc
	require.NoError(t, decodeStrictNode(nodes[1], &binding))
	return policy, binding
}

func decodeStrictNode(node *yaml.Node, out any) error {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	if err := enc.Encode(node); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	dec := yaml.NewDecoder(&buf)
	dec.KnownFields(true)
	return dec.Decode(out)
}

func findVariable(t *testing.T, vars []celVariableSpec, name string) (string, bool) {
	t.Helper()
	for _, v := range vars {
		if v.Name == name {
			return v.Expression, true
		}
	}
	return "", false
}

func specWithExposedServices(t *testing.T) *config.ClusterSpec {
	t.Helper()
	spec := config.DefaultSpec()
	spec.Network.ExposedServices = []config.ExposedServiceSpec{
		{
			Name: "ssh-edge",
			VIP:  "10.99.1.11",
			Ports: []config.ServicePortSpec{
				{Name: "ssh", Port: 2222, TargetPort: "2222", Protocol: "TCP"},
			},
			Selector: map[string]string{
				"app.kubernetes.io/name": "ssh-relay",
			},
			BackendNamespace:      "relay-ns",
			BackendServiceAccount: "ssh-relay",
			DNSName:               "relay.cluster.internal",
			AllowedPeerCIDRs:      []string{"10.99.0.10/32"},
		},
		{
			Name: "web-edge",
			VIP:  "10.99.1.10",
			Ports: []config.ServicePortSpec{
				{Name: "https-udp", Port: 443, TargetPort: "8443", Protocol: "UDP"},
				{Name: "https-tcp", Port: 443, TargetPort: "8443", Protocol: "TCP"},
				{Name: "metrics-udp", Port: 8443, TargetPort: "metrics", Protocol: "UDP"},
			},
			Selector: map[string]string{
				"tier": "frontend",
				"app":  "edge-proxy",
			},
			BackendNamespace:      "apps",
			BackendServiceAccount: "edge-proxy",
			DNSName:               "edge.cluster.internal",
			AllowedPeerCIDRs:      []string{"10.99.0.10/32", "10.99.0.254/32"},
			TLSSecretRef:          "edge-tls",
		},
		{
			Name: "admin-edge",
			VIP:  "10.99.1.12",
			Ports: []config.ServicePortSpec{
				{Name: "https", Port: 443, TargetPort: "9443", Protocol: "TCP"},
			},
			Selector: map[string]string{
				"app": "admin-proxy",
			},
			BackendNamespace:      "apps",
			BackendServiceAccount: "admin-proxy",
			DNSName:               "admin.cluster.internal",
			AllowedPeerCIDRs:      []string{"10.99.0.254/32"},
		},
	}
	spec.ApplyDefaults()
	require.NoError(t, spec.Validate())
	return &spec
}

func TestRenderPSAConfig(t *testing.T) {
	raw := RenderPSAConfig()
	require.NotEmpty(t, raw)

	var cfg admissionConfigYAML
	dec := yaml.NewDecoder(strings.NewReader(raw))
	dec.KnownFields(true)
	require.NoError(t, dec.Decode(&cfg))

	var trailing any
	require.ErrorIs(t, dec.Decode(&trailing), io.EOF)

	assert.Equal(t, "apiserver.config.k8s.io/v1", cfg.APIVersion)
	assert.Equal(t, "AdmissionConfiguration", cfg.Kind)
	require.Len(t, cfg.Plugins, 1)

	plugin := cfg.Plugins[0]
	assert.Equal(t, "PodSecurity", plugin.Name)
	assert.Equal(t, "pod-security.admission.config.k8s.io/v1", plugin.Configuration.APIVersion)
	assert.Equal(t, "PodSecurityConfiguration", plugin.Configuration.Kind)
	assert.Equal(t, map[string]string{
		"enforce":         config.PSALevelRestricted,
		"enforce-version": PSAVersionLatest,
		"audit":           config.PSALevelRestricted,
		"audit-version":   PSAVersionLatest,
		"warn":            config.PSALevelRestricted,
		"warn-version":    PSAVersionLatest,
	}, plugin.Configuration.Defaults)
	assert.Empty(t, plugin.Configuration.Exemptions.Namespaces)
	assert.Empty(t, plugin.Configuration.Exemptions.Usernames)
	assert.Empty(t, plugin.Configuration.Exemptions.RuntimeClasses)
}

func TestPlanNamespacePSA(t *testing.T) {
	t.Run("default spec places kube-system first and includes berth-system", func(t *testing.T) {
		spec := config.DefaultSpec()
		plan, err := PlanNamespacePSA(&spec)
		require.NoError(t, err)
		require.Len(t, plan, 2)

		assert.Equal(t, NamespacePSALabels{
			Namespace: NamespaceKubeSystem,
			Enforce:   config.PSALevelPrivileged,
			Warn:      config.PSALevelRestricted,
			Audit:     config.PSALevelRestricted,
			Version:   PSAVersionLatest,
		}, plan[0])
		assert.Equal(t, NamespacePSALabels{
			Namespace: NamespaceBerthSystem,
			Enforce:   config.PSALevelRestricted,
			Warn:      config.PSALevelRestricted,
			Audit:     config.PSALevelRestricted,
			Version:   PSAVersionLatest,
		}, plan[1])
	})

	t.Run("merges configured namespaces deterministically with kube-system first", func(t *testing.T) {
		spec := config.DefaultSpec()
		spec.Security.NamespacePSA = []config.NamespacePSASpec{
			{Name: "workloads", Enforce: config.PSALevelBaseline},
			{Name: NamespaceKubeSystem, Enforce: config.PSALevelPrivileged},
			{Name: "apps", Enforce: config.PSALevelRestricted},
			{Name: NamespaceBerthSystem, Enforce: config.PSALevelRestricted},
			{Name: "default", Enforce: config.PSALevelRestricted},
		}
		spec.ApplyDefaults()

		plan, err := PlanNamespacePSA(&spec)
		require.NoError(t, err)

		gotNames := make([]string, 0, len(plan))
		for _, entry := range plan {
			gotNames = append(gotNames, entry.Namespace)
		}
		assert.Equal(t, []string{
			NamespaceKubeSystem,
			"apps",
			NamespaceBerthSystem,
			"default",
			"workloads",
		}, gotNames)
		assert.Equal(t, config.PSALevelPrivileged, plan[0].Enforce)
		assert.Equal(t, config.PSALevelBaseline, plan[4].Enforce)
		assert.Equal(t, config.PSALevelRestricted, plan[4].Warn)
		assert.Equal(t, config.PSALevelRestricted, plan[4].Audit)
	})

	t.Run("rejects invalid specs and weakened berth-system", func(t *testing.T) {
		cases := []struct {
			name    string
			spec    func() *config.ClusterSpec
			wantErr string
		}{
			{
				name:    "nil spec",
				spec:    func() *config.ClusterSpec { return nil },
				wantErr: "must not be nil",
			},
			{
				name: "invalid spec",
				spec: func() *config.ClusterSpec {
					s := config.DefaultSpec()
					s.APIVersion = "invalid/v1"
					return &s
				},
				wantErr: "invalid cluster spec",
			},
			{
				name: "berth-system weakened to baseline",
				spec: func() *config.ClusterSpec {
					s := config.DefaultSpec()
					s.Security.NamespacePSA = []config.NamespacePSASpec{
						{Name: NamespaceBerthSystem, Enforce: config.PSALevelBaseline},
					}
					s.ApplyDefaults()
					return &s
				},
				wantErr: "berth-system",
			},
			{
				name: "berth-system weakened to privileged",
				spec: func() *config.ClusterSpec {
					s := config.DefaultSpec()
					s.Security.NamespacePSA = []config.NamespacePSASpec{
						{Name: NamespaceBerthSystem, Enforce: config.PSALevelPrivileged},
					}
					s.ApplyDefaults()
					return &s
				},
				wantErr: "berth-system",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := PlanNamespacePSA(tc.spec())
				require.ErrorContains(t, err, tc.wantErr)
			})
		}
	})
}

func TestNamespacePSAManifests(t *testing.T) {
	t.Run("Labels defaults empty version to latest", func(t *testing.T) {
		entry := NamespacePSALabels{
			Namespace: "apps",
			Enforce:   config.PSALevelRestricted,
			Warn:      config.PSALevelRestricted,
			Audit:     config.PSALevelRestricted,
		}
		labels := entry.Labels()
		assert.Equal(t, map[string]string{
			PSALabelEnforce:        config.PSALevelRestricted,
			PSALabelEnforceVersion: PSAVersionLatest,
			PSALabelWarn:           config.PSALevelRestricted,
			PSALabelWarnVersion:    PSAVersionLatest,
			PSALabelAudit:          config.PSALevelRestricted,
			PSALabelAuditVersion:   PSAVersionLatest,
		}, labels)
	})

	t.Run("RenderNamespacePSAManifests produces valid ordered Namespace docs", func(t *testing.T) {
		spec := config.DefaultSpec()
		spec.Security.NamespacePSA = []config.NamespacePSASpec{
			{Name: "edge-gw", Enforce: config.PSALevelRestricted},
			{Name: "batch", Enforce: config.PSALevelBaseline},
		}
		spec.ApplyDefaults()

		raw, err := RenderNamespacePSAManifests(&spec)
		require.NoError(t, err)

		nodes := decodeAllYAMLNodes(t, raw)
		require.Len(t, nodes, 4)

		expectedOrder := []struct {
			name    string
			enforce string
		}{
			{NamespaceKubeSystem, config.PSALevelPrivileged},
			{"batch", config.PSALevelBaseline},
			{NamespaceBerthSystem, config.PSALevelRestricted},
			{"edge-gw", config.PSALevelRestricted},
		}

		for i, want := range expectedOrder {
			var ns namespaceDoc
			require.NoError(t, decodeStrictNode(nodes[i], &ns))
			assert.Equal(t, "v1", ns.APIVersion)
			assert.Equal(t, "Namespace", ns.Kind)
			assert.Equal(t, want.name, ns.Metadata.Name)
			assert.Equal(t, want.enforce, ns.Metadata.Labels[PSALabelEnforce])
			assert.Equal(t, PSAVersionLatest, ns.Metadata.Labels[PSALabelEnforceVersion])
			assert.Equal(t, config.PSALevelRestricted, ns.Metadata.Labels[PSALabelWarn])
			assert.Equal(t, PSAVersionLatest, ns.Metadata.Labels[PSALabelWarnVersion])
			assert.Equal(t, config.PSALevelRestricted, ns.Metadata.Labels[PSALabelAudit])
			assert.Equal(t, PSAVersionLatest, ns.Metadata.Labels[PSALabelAuditVersion])
		}
	})

	t.Run("RenderNamespacePSAManifest single doc positive and negative", func(t *testing.T) {
		raw, err := RenderNamespacePSAManifest(NamespacePSALabels{
			Namespace: NamespaceKubeSystem,
			Enforce:   config.PSALevelPrivileged,
			Warn:      config.PSALevelRestricted,
			Audit:     config.PSALevelRestricted,
			Version:   PSAVersionLatest,
		})
		require.NoError(t, err)
		nodes := decodeAllYAMLNodes(t, raw)
		require.Len(t, nodes, 1)

		var ns namespaceDoc
		require.NoError(t, decodeStrictNode(nodes[0], &ns))
		assert.Equal(t, NamespaceKubeSystem, ns.Metadata.Name)
		assert.Equal(t, config.PSALevelPrivileged, ns.Metadata.Labels[PSALabelEnforce])

		negCases := []struct {
			name    string
			entry   NamespacePSALabels
			wantErr string
		}{
			{
				name:    "empty namespace",
				entry:   NamespacePSALabels{Enforce: config.PSALevelRestricted, Warn: config.PSALevelRestricted, Audit: config.PSALevelRestricted},
				wantErr: "DNS-1123",
			},
			{
				name:    "invalid DNS-1123 namespace",
				entry:   NamespacePSALabels{Namespace: "-bad", Enforce: config.PSALevelRestricted, Warn: config.PSALevelRestricted, Audit: config.PSALevelRestricted},
				wantErr: "DNS-1123",
			},
			{
				name:    "invalid enforce",
				entry:   NamespacePSALabels{Namespace: "apps", Enforce: "custom", Warn: config.PSALevelRestricted, Audit: config.PSALevelRestricted},
				wantErr: "enforce",
			},
			{
				name:    "non-restricted warn",
				entry:   NamespacePSALabels{Namespace: "apps", Enforce: config.PSALevelRestricted, Warn: config.PSALevelBaseline, Audit: config.PSALevelRestricted},
				wantErr: "warn",
			},
			{
				name:    "non-restricted audit",
				entry:   NamespacePSALabels{Namespace: "apps", Enforce: config.PSALevelRestricted, Warn: config.PSALevelRestricted, Audit: config.PSALevelBaseline},
				wantErr: "audit",
			},
			{
				name:    "kube-system non-privileged",
				entry:   NamespacePSALabels{Namespace: NamespaceKubeSystem, Enforce: config.PSALevelRestricted, Warn: config.PSALevelRestricted, Audit: config.PSALevelRestricted},
				wantErr: NamespaceKubeSystem,
			},
			{
				name:    "berth-system non-restricted",
				entry:   NamespacePSALabels{Namespace: NamespaceBerthSystem, Enforce: config.PSALevelPrivileged, Warn: config.PSALevelRestricted, Audit: config.PSALevelRestricted},
				wantErr: NamespaceBerthSystem,
			},
		}
		for _, tc := range negCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := RenderNamespacePSAManifest(tc.entry)
				require.ErrorContains(t, err, tc.wantErr)
			})
		}

		_, err = RenderNamespacePSAManifests(nil)
		require.ErrorContains(t, err, "must not be nil")
	})
}

func TestRenderServiceExposureVAP_EmptyExposedServices(t *testing.T) {
	spec := config.DefaultSpec()
	raw, err := RenderServiceExposureVAP(&spec)
	require.NoError(t, err)

	policy, binding := decodeVAPPair(t, raw)

	assert.Equal(t, admissionRegistrationAPIVersion, policy.APIVersion)
	assert.Equal(t, "ValidatingAdmissionPolicy", policy.Kind)
	assert.Equal(t, ServiceExposurePolicyName, policy.Metadata.Name)
	assert.Equal(t, "Fail", policy.Spec.FailurePolicy)

	require.Len(t, policy.Spec.MatchConstraints.ResourceRules, 1)
	rule := policy.Spec.MatchConstraints.ResourceRules[0]
	assert.Equal(t, []string{""}, rule.APIGroups)
	assert.Equal(t, []string{"v1"}, rule.APIVersions)
	assert.Equal(t, []string{"CREATE", "UPDATE"}, rule.Operations)
	assert.Equal(t, []string{"services"}, rule.Resources)
	assert.Equal(t, "Namespaced", rule.Scope)

	assert.Equal(t, admissionRegistrationAPIVersion, binding.APIVersion)
	assert.Equal(t, "ValidatingAdmissionPolicyBinding", binding.Kind)
	assert.Equal(t, ServiceExposurePolicyName, binding.Metadata.Name)
	assert.Equal(t, ServiceExposurePolicyName, binding.Spec.PolicyName)
	assert.Equal(t, []string{"Deny"}, binding.Spec.ValidationActions)

	// MatchCondition must short-circuit on CREATE before touching oldObject and
	// compare only bounded security-relevant Service fields (never whole-struct object.?spec).
	require.Len(t, policy.Spec.MatchConditions, 1)
	mc := policy.Spec.MatchConditions[0].Expression
	assert.True(t, strings.HasPrefix(mc, "request.operation == 'CREATE' || "), "CREATE guard must come first: %s", mc)
	assert.NotContains(t, mc, "object.?spec != oldObject.?spec")
	for _, fieldCmp := range []string{
		"object.spec.?type != oldObject.spec.?type",
		"object.spec.?ports != oldObject.spec.?ports",
		"object.spec.?selector != oldObject.spec.?selector",
		"object.spec.?externalIPs != oldObject.spec.?externalIPs",
		"object.spec.?loadBalancerIP != oldObject.spec.?loadBalancerIP",
		"object.spec.?loadBalancerClass != oldObject.spec.?loadBalancerClass",
		"object.spec.?allocateLoadBalancerNodePorts != oldObject.spec.?allocateLoadBalancerNodePorts",
		"object.spec.?externalTrafficPolicy != oldObject.spec.?externalTrafficPolicy",
		"object.metadata.?labels != oldObject.metadata.?labels",
		"object.metadata.?annotations != oldObject.metadata.?annotations",
	} {
		assert.Contains(t, mc, fieldCmp)
	}

	// Verify all required optional-safe CEL variable accesses.
	requiredVars := map[string]string{
		"labels":                "object.metadata.?labels.orValue({})",
		"annotations":           "object.metadata.?annotations.orValue({})",
		"svcType":               "object.spec.?type.orValue('ClusterIP')",
		"ports":                 "object.spec.?ports.orValue([])",
		"externalIPs":           "object.spec.?externalIPs.orValue([])",
		"loadBalancerIP":        "object.spec.?loadBalancerIP.orValue('')",
		"loadBalancerClass":     "object.spec.?loadBalancerClass.orValue('')",
		"selector":              "object.spec.?selector.orValue({})",
		"allocateNodePorts":     "object.spec.?allocateLoadBalancerNodePorts.orValue(true)",
		"externalTrafficPolicy": "object.spec.?externalTrafficPolicy.orValue('')",
	}
	for name, wantExpr := range requiredVars {
		got, ok := findVariable(t, policy.Spec.Variables, name)
		require.True(t, ok, "missing variable %s", name)
		assert.Equal(t, wantExpr, got)
	}

	// Empty ExposedServices must not emit any allowedSvc* or untyped standalone [] variable.
	for _, v := range policy.Spec.Variables {
		assert.False(t, strings.HasPrefix(v.Name, "allowedSvc"), "unexpected variable %s", v.Name)
		assert.NotEqual(t, "[]", strings.TrimSpace(v.Expression))
	}

	joinedValidations := joinValidations(policy.Spec.Validations)
	assert.Contains(t, joinedValidations, "variables.svcType != 'NodePort'")
	assert.Contains(t, joinedValidations, "size(variables.externalIPs) == 0")
	assert.Contains(t, joinedValidations, "variables.loadBalancerIP == ''")
	assert.Contains(t, joinedValidations, "!has(object.spec.loadBalancerClass) && variables.loadBalancerClass == ''")
	assert.Contains(t, joinedValidations, "!has(object.spec.ports) || object.spec.ports.all(p, !has(p.nodePort) || p.nodePort == 0)")
	assert.Contains(t, joinedValidations, "!('io.cilium/lb-ipam-ips' in variables.annotations)")
	for _, sharingKey := range []string{
		"lbipam.cilium.io/sharing-key",
		"lbipam.cilium.io/sharing-cross-namespace",
		"io.cilium/lb-ipam-sharing-key",
		"io.cilium/lb-ipam-sharing-cross-namespace",
	} {
		assert.Contains(t, joinedValidations, "!('"+sharingKey+"' in variables.annotations)")
	}
	assert.Contains(t, joinedValidations, "!variables.isExposed")
	assert.NotContains(t, joinedValidations, "variables.allowedSvc")
}

func TestRenderServiceExposureVAP_PopulatedExposedServices(t *testing.T) {
	spec := specWithExposedServices(t)
	raw, err := RenderServiceExposureVAP(spec)
	require.NoError(t, err)

	// Re-rendering with reversed ExposedServices order must produce byte-identical YAML.
	specReversed := specWithExposedServices(t)
	specReversed.Network.ExposedServices[0], specReversed.Network.ExposedServices[1] =
		specReversed.Network.ExposedServices[1], specReversed.Network.ExposedServices[0]
	rawReversed, err := RenderServiceExposureVAP(specReversed)
	require.NoError(t, err)
	assert.Equal(t, raw, rawReversed)

	policy, binding := decodeVAPPair(t, raw)
	assert.Equal(t, ServiceExposurePolicyName, policy.Metadata.Name)
	assert.Equal(t, []string{"Deny"}, binding.Spec.ValidationActions)

	// Sorted order: apps/admin-edge (0), apps/web-edge (1), relay-ns/ssh-edge (2).
	svc0, ok := findVariable(t, policy.Spec.Variables, "allowedSvc0")
	require.True(t, ok)
	assert.Contains(t, svc0, "request.namespace == 'apps'")
	assert.NotContains(t, svc0, "object.metadata.?namespace")
	assert.Contains(t, svc0, "object.metadata.?name.orValue('') == 'admin-edge'")
	assert.Contains(t, svc0, "variables.annotations[?'lbipam.cilium.io/ips'].orValue('') == '10.99.1.12'")
	assert.Contains(t, svc0, "size(variables.ports) == 1")
	assert.NotContains(t, svc0, "variables.ports.exists(")

	svc1, ok := findVariable(t, policy.Spec.Variables, "allowedSvc1")
	require.True(t, ok)
	assert.Contains(t, svc1, "request.namespace == 'apps'")
	assert.Contains(t, svc1, "object.metadata.?name.orValue('') == 'web-edge'")
	assert.Contains(t, svc1, "variables.annotations[?'lbipam.cilium.io/ips'].orValue('') == '10.99.1.10'")
	assert.Contains(t, svc1, "has(object.spec.selector) && variables.selector == {'app': 'edge-proxy', 'tier': 'frontend'}")
	assert.Contains(t, svc1, "size(variables.ports) == 3")
	assert.Contains(t, svc1, "p.port == 443 && (has(p.targetPort) ? string(p.targetPort) : string(p.port)) == '8443' && p.?protocol.orValue('TCP') == 'TCP'")
	assert.Contains(t, svc1, "p.port == 443 && (has(p.targetPort) ? string(p.targetPort) : string(p.port)) == '8443' && p.?protocol.orValue('TCP') == 'UDP'")
	assert.Contains(t, svc1, "p.port == 8443 && (has(p.targetPort) ? string(p.targetPort) : string(p.port)) == 'metrics' && p.?protocol.orValue('TCP') == 'UDP'")
	assert.Contains(t, svc1, "variables.ports.all(p, ")
	assert.Contains(t, svc1, "variables.ports.exists(p, (p.port == 443 && (has(p.targetPort) ? string(p.targetPort) : string(p.port)) == '8443' && p.?protocol.orValue('TCP') == 'TCP'))")
	assert.Contains(t, svc1, "variables.ports.exists(p, (p.port == 443 && (has(p.targetPort) ? string(p.targetPort) : string(p.port)) == '8443' && p.?protocol.orValue('TCP') == 'UDP'))")
	assert.Contains(t, svc1, "variables.ports.exists(p, (p.port == 8443")

	svc2, ok := findVariable(t, policy.Spec.Variables, "allowedSvc2")
	require.True(t, ok)
	assert.Contains(t, svc2, "request.namespace == 'relay-ns'")
	assert.Contains(t, svc2, "object.metadata.?name.orValue('') == 'ssh-edge'")
	assert.Contains(t, svc2, "variables.annotations[?'lbipam.cilium.io/ips'].orValue('') == '10.99.1.11'")
	assert.Contains(t, svc2, "has(object.spec.selector) && variables.selector == {'app.kubernetes.io/name': 'ssh-relay'}")
	assert.Contains(t, svc2, "size(variables.ports) == 1")
	assert.NotContains(t, svc2, "variables.ports.exists(")

	joinedValidations := joinValidations(policy.Spec.Validations)
	assert.Contains(t, joinedValidations, "variables.labels[?'berth.io/exposure'].orValue('') == 'true'")
	assert.Contains(t, joinedValidations, "variables.allocateNodePorts == false")
	assert.Contains(t, joinedValidations, "variables.externalTrafficPolicy == 'Cluster'")
	assert.Contains(t, joinedValidations, "!variables.isExposed || (variables.allowedSvc0 || variables.allowedSvc1 || variables.allowedSvc2)")
}

func TestRenderServiceExposureVAP_NegativeAndCELQuoting(t *testing.T) {
	_, err := RenderServiceExposureVAP(nil)
	require.ErrorContains(t, err, "must not be nil")

	badSpec := config.DefaultSpec()
	badSpec.Network.VIPPoolCIDR = "not-a-cidr"
	_, err = RenderServiceExposureVAP(&badSpec)
	require.ErrorContains(t, err, "invalid cluster spec")

	celCases := []struct {
		name    string
		input   string
		wantErr string
	}{
		{name: "single quote", input: "foo'bar", wantErr: "unsafe character"},
		{name: "double quote", input: `foo"bar`, wantErr: "unsafe character"},
		{name: "backslash", input: `foo\bar`, wantErr: "unsafe character"},
		{name: "backtick", input: "foo`bar", wantErr: "unsafe character"},
		{name: "newline", input: "foo\nbar", wantErr: "control or non-ASCII"},
		{name: "carriage return", input: "foo\rbar", wantErr: "control or non-ASCII"},
		{name: "nul byte", input: "foo\x00bar", wantErr: "control or non-ASCII"},
		{name: "tab", input: "foo\tbar", wantErr: "control or non-ASCII"},
		{name: "non-ASCII", input: "caf\u00e9", wantErr: "control or non-ASCII"},
		{name: "invalid UTF-8", input: string([]byte{0xff, 0xfe}), wantErr: "invalid UTF-8"},
	}
	for _, tc := range celCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := celStringLiteral(tc.input)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}

	lit, err := celStringLiteral("10.99.1.10")
	require.NoError(t, err)
	assert.Equal(t, "'10.99.1.10'", lit)

	_, err = celStringList(nil)
	require.ErrorContains(t, err, "must not be empty")
	_, err = celStringList([]string{"ok", "bad'entry"})
	require.ErrorContains(t, err, "unsafe character")

	// Exercise direct builder error paths when bypassing config.Validate.
	baseSvc := &config.ExposedServiceSpec{
		Name:             "edge",
		VIP:              "10.99.1.10",
		BackendNamespace: "apps",
		Selector:         map[string]string{"app": "edge"},
		Ports:            []config.ServicePortSpec{{Port: 443, TargetPort: "8443", Protocol: "TCP"}},
	}
	mutators := []struct {
		name    string
		mutate  func(*config.ExposedServiceSpec)
		wantErr string
	}{
		{name: "bad namespace", mutate: func(s *config.ExposedServiceSpec) { s.BackendNamespace = "bad'ns" }, wantErr: "backendNamespace"},
		{name: "bad name", mutate: func(s *config.ExposedServiceSpec) { s.Name = "bad'name" }, wantErr: "name"},
		{name: "bad vip", mutate: func(s *config.ExposedServiceSpec) { s.VIP = "10.99.1.10\n" }, wantErr: "vip"},
		{name: "bad selector key", mutate: func(s *config.ExposedServiceSpec) { s.Selector = map[string]string{"bad'key": "v"} }, wantErr: "selector"},
		{name: "bad selector val", mutate: func(s *config.ExposedServiceSpec) { s.Selector = map[string]string{"k": "bad'val"} }, wantErr: "selector"},
		{name: "bad targetPort", mutate: func(s *config.ExposedServiceSpec) {
			s.Ports = []config.ServicePortSpec{{Port: 443, TargetPort: "8443'", Protocol: "TCP"}}
		}, wantErr: "targetPort"},
		{name: "bad protocol", mutate: func(s *config.ExposedServiceSpec) {
			s.Ports = []config.ServicePortSpec{{Port: 443, TargetPort: "8443", Protocol: "TCP'"}}
		}, wantErr: "protocol"},
	}
	for _, tc := range mutators {
		t.Run(tc.name, func(t *testing.T) {
			cp := *baseSvc
			tc.mutate(&cp)
			_, err := buildAllowedServiceExpr(&cp)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestLockedNamespaces(t *testing.T) {
	t.Run("default spec locks berth-system and kube-system", func(t *testing.T) {
		spec := config.DefaultSpec()
		got, err := LockedNamespaces(&spec)
		require.NoError(t, err)
		assert.Equal(t, []string{NamespaceBerthSystem, NamespaceKubeSystem}, got)
	})

	t.Run("unions exposed namespaces and extra namespaces sorted and deduplicated", func(t *testing.T) {
		spec := specWithExposedServices(t)
		spec.Security.PolicyLock.ExtraNamespaces = []string{
			"metrics-ns",
			"apps",
			NamespaceKubeSystem,
			"alpha-ns",
		}
		got, err := LockedNamespaces(spec)
		require.NoError(t, err)
		assert.Equal(t, []string{
			"alpha-ns",
			"apps",
			NamespaceBerthSystem,
			NamespaceKubeSystem,
			"metrics-ns",
			"relay-ns",
		}, got)
	})

	t.Run("rejects nil and invalid spec", func(t *testing.T) {
		_, err := LockedNamespaces(nil)
		require.ErrorContains(t, err, "must not be nil")

		bad := config.DefaultSpec()
		bad.Security.PolicyLock.ExtraNamespaces = []string{"BAD_NS"}
		_, err = LockedNamespaces(&bad)
		require.ErrorContains(t, err, "invalid cluster spec")
	})
}

func TestRenderPolicyLockVAP(t *testing.T) {
	t.Run("empty AllowedSubjects omits allowedSubjects variable and matches Cluster vs Namespaced rules", func(t *testing.T) {
		spec := specWithExposedServices(t)
		spec.Security.PolicyLock.ExtraNamespaces = []string{"data-ns"}
		spec.Security.NamespacePSA = []config.NamespacePSASpec{
			{Name: "psa-only-ns", Enforce: config.PSALevelBaseline, Warn: config.PSALevelRestricted, Audit: config.PSALevelRestricted},
			{Name: "apps", Enforce: config.PSALevelRestricted, Warn: config.PSALevelRestricted, Audit: config.PSALevelRestricted},
		}

		raw, err := RenderPolicyLockVAP(spec)
		require.NoError(t, err)
		assert.NotContains(t, raw, "ConfigMap")
		assert.NotContains(t, raw, "paramRef")
		assert.NotContains(t, raw, "paramKind")

		policy, binding := decodeVAPPair(t, raw)

		assert.Equal(t, admissionRegistrationAPIVersion, policy.APIVersion)
		assert.Equal(t, "ValidatingAdmissionPolicy", policy.Kind)
		assert.Equal(t, PolicyLockPolicyName, policy.Metadata.Name)
		assert.Equal(t, "Fail", policy.Spec.FailurePolicy)

		assert.Equal(t, admissionRegistrationAPIVersion, binding.APIVersion)
		assert.Equal(t, "ValidatingAdmissionPolicyBinding", binding.Kind)
		assert.Equal(t, PolicyLockPolicyName, binding.Metadata.Name)
		assert.Equal(t, PolicyLockPolicyName, binding.Spec.PolicyName)
		assert.Equal(t, []string{"Deny"}, binding.Spec.ValidationActions)

		// Verify Cluster vs Namespaced rules, absence of dead admissionregistration.k8s.io
		// self-protection rule, and total exclusion of /status and runtime objects.
		rules := policy.Spec.MatchConstraints.ResourceRules
		require.Len(t, rules, 4)

		assert.Equal(t, resourceRuleSpec{
			APIGroups:   []string{"cilium.io"},
			APIVersions: []string{"v2", "v2alpha1"},
			Operations:  []string{"CREATE", "UPDATE", "DELETE"},
			Resources: []string{
				"ciliumclusterwidenetworkpolicies",
				"ciliumloadbalancerippools",
				"ciliumclusterwideenvoyconfigs",
				"ciliumegressgatewaypolicies",
				"ciliumcidrgroups",
			},
			Scope: "Cluster",
		}, rules[0])
		assert.Equal(t, resourceRuleSpec{
			APIGroups:   []string{""},
			APIVersions: []string{"v1"},
			Operations:  []string{"CREATE", "UPDATE", "DELETE"},
			Resources:   []string{"namespaces"},
			Scope:       "Cluster",
		}, rules[1])
		assert.Equal(t, resourceRuleSpec{
			APIGroups:   []string{"cilium.io"},
			APIVersions: []string{"v2", "v2alpha1"},
			Operations:  []string{"CREATE", "UPDATE", "DELETE"},
			Resources:   []string{"ciliumnetworkpolicies", "ciliumenvoyconfigs"},
			Scope:       "Namespaced",
		}, rules[2])
		assert.Equal(t, resourceRuleSpec{
			APIGroups:   []string{"networking.k8s.io"},
			APIVersions: []string{"v1"},
			Operations:  []string{"CREATE", "UPDATE", "DELETE"},
			Resources:   []string{"networkpolicies"},
			Scope:       "Namespaced",
		}, rules[3])

		for _, r := range rules {
			assert.NotContains(t, r.APIGroups, "admissionregistration.k8s.io")
			for _, res := range r.Resources {
				assert.NotContains(t, res, "/status")
				assert.NotContains(t, res, "*")
				assert.NotEqual(t, "ciliumnodes", res)
				assert.NotEqual(t, "ciliumidentities", res)
				assert.NotEqual(t, "ciliumendpoints", res)
			}
		}

		require.Len(t, policy.Spec.MatchConditions, 1)
		assert.Equal(t, "request.subResource == ''", policy.Spec.MatchConditions[0].Expression)

		lockedExpr, ok := findVariable(t, policy.Spec.Variables, "lockedNamespaces")
		require.True(t, ok)
		assert.Equal(t, "['apps', 'berth-system', 'data-ns', 'kube-system', 'relay-ns']", lockedExpr)

		// v1/namespaces lock protects LockedNamespaces union all security.namespacePSA[] namespaces.
		protectedExpr, ok := findVariable(t, policy.Spec.Variables, "protectedNamespaces")
		require.True(t, ok)
		assert.Equal(t, "['apps', 'berth-system', 'data-ns', 'kube-system', 'psa-only-ns', 'relay-ns']", protectedExpr)

		nsLockExpr, ok := findVariable(t, policy.Spec.Variables, "isLockedNamespaceObject")
		require.True(t, ok)
		assert.Contains(t, nsLockExpr, "request.name in variables.protectedNamespaces")

		_, hasProtectedPolicies := findVariable(t, policy.Spec.Variables, "protectedPolicies")
		assert.False(t, hasProtectedPolicies)
		_, hasProtectedAdmission := findVariable(t, policy.Spec.Variables, "isProtectedAdmissionPolicy")
		assert.False(t, hasProtectedAdmission)

		_, hasAllowedSubj := findVariable(t, policy.Spec.Variables, "allowedSubjects")
		assert.False(t, hasAllowedSubj, "empty AllowedSubjects must not emit untyped [] variable")

		authExpr, ok := findVariable(t, policy.Spec.Variables, "isAuthorized")
		require.True(t, ok)
		assert.Contains(t, authExpr, "request.userInfo.username == 'berth-operator' && ('berth:operators' in request.userInfo.?groups.orValue([]))")
		assert.Contains(t, authExpr, "'system:masters' in request.userInfo.?groups.orValue([])")
		assert.NotContains(t, authExpr, "in request.userInfo.groups")
		assert.Contains(t, authExpr, "(request.operation == 'DELETE' && request.userInfo.username == 'system:serviceaccount:kube-system:namespace-controller' && !variables.isClusterCiliumPolicy)")
		assert.NotContains(t, authExpr, "allowedSubjects")
	})

	t.Run("non-empty AllowedSubjects renders sorted CEL list and authorizes subjects", func(t *testing.T) {
		spec := config.DefaultSpec()
		spec.Security.PolicyLock.AllowedSubjects = []string{
			"system:serviceaccount:berth-system:policy-sync",
			"ops-reconciler",
		}
		raw, err := RenderPolicyLockVAP(&spec)
		require.NoError(t, err)

		policy, _ := decodeVAPPair(t, raw)
		subjExpr, ok := findVariable(t, policy.Spec.Variables, "allowedSubjects")
		require.True(t, ok)
		assert.Equal(t, "['ops-reconciler', 'system:serviceaccount:berth-system:policy-sync']", subjExpr)

		authExpr, ok := findVariable(t, policy.Spec.Variables, "isAuthorized")
		require.True(t, ok)
		assert.Contains(t, authExpr, "(request.userInfo.username in variables.allowedSubjects)")

		nsLockExpr, ok := findVariable(t, policy.Spec.Variables, "isLockedNamespaceObject")
		require.True(t, ok)
		assert.Contains(t, nsLockExpr, "object.metadata.?name.orValue('') in variables.protectedNamespaces")
		assert.Contains(t, nsLockExpr, "oldObject.metadata.?name.orValue('') in variables.protectedNamespaces")
	})

	t.Run("negative cases and direct CEL validation", func(t *testing.T) {
		_, err := buildAllowedPortsExpr(nil)
		require.ErrorContains(t, err, "at least one port")

		_, err = RenderPolicyLockVAP(nil)
		require.ErrorContains(t, err, "must not be nil")

		bad := config.DefaultSpec()
		bad.Security.PolicyLock.AllowedSubjects = []string{"system:anonymous"}
		_, err = RenderPolicyLockVAP(&bad)
		require.ErrorContains(t, err, "invalid cluster spec")

		_, err = buildPolicyLockVariables(nil, []string{"kube-system"}, nil)
		require.ErrorContains(t, err, "lockedNamespaces")

		_, err = buildPolicyLockVariables([]string{"kube-system"}, nil, nil)
		require.ErrorContains(t, err, "protectedNamespaces")

		_, err = buildPolicyLockVariables([]string{"kube-system"}, []string{"kube-system"}, []string{"bad'subject"})
		require.ErrorContains(t, err, "allowedSubjects")
	})
}

func TestAppArmorProfiles(t *testing.T) {
	t.Run("empty list returns nil profiles and empty loader unit", func(t *testing.T) {
		spec := config.DefaultSpec()
		profiles, err := RenderAppArmorProfiles(&spec)
		require.NoError(t, err)
		assert.Nil(t, profiles)

		unit, err := RenderAppArmorLoaderUnit(&spec)
		require.NoError(t, err)
		assert.Empty(t, unit)
	})

	t.Run("renders deterministic generic AppArmor 4.0 profiles and systemd loader", func(t *testing.T) {
		spec := config.DefaultSpec()
		spec.Security.AppArmorUsernsProfiles = []string{"worker-b", "alpha.1"}

		profiles, err := RenderAppArmorProfiles(&spec)
		require.NoError(t, err)
		require.Len(t, profiles, 2)

		assert.Equal(t, "berth-userns-alpha.1", profiles[0].Name)
		assert.Equal(t, "/etc/apparmor.d/berth-userns-alpha.1", profiles[0].Path)
		assert.Contains(t, profiles[0].Content, "abi <abi/4.0>,")
		assert.Contains(t, profiles[0].Content, "include <tunables/global>")
		assert.Contains(t, profiles[0].Content, "profile berth-userns-alpha.1 /{usr/local/bin,usr/bin}/alpha.1 flags=(unconfined) {")
		assert.Contains(t, profiles[0].Content, "  userns,")

		assert.Equal(t, "berth-userns-worker-b", profiles[1].Name)
		assert.Equal(t, "/etc/apparmor.d/berth-userns-worker-b", profiles[1].Path)
		assert.Contains(t, profiles[1].Content, "profile berth-userns-worker-b /{usr/local/bin,usr/bin}/worker-b flags=(unconfined) {")

		unit, err := RenderAppArmorLoaderUnit(&spec)
		require.NoError(t, err)
		assert.Contains(t, unit, "After=local-fs.target apparmor.service")
		assert.Contains(t, unit, "Before=k3s.service")
		assert.Contains(t, unit, "Type=oneshot")
		assert.Contains(t, unit, "RemainAfterExit=yes")
		assert.Contains(t, unit, "ExecStart=/sbin/apparmor_parser -r -W /etc/apparmor.d/berth-userns-alpha.1")
		assert.Contains(t, unit, "ExecStart=/sbin/apparmor_parser -r -W /etc/apparmor.d/berth-userns-worker-b")
		assert.Less(t,
			strings.Index(unit, "berth-userns-alpha.1"),
			strings.Index(unit, "berth-userns-worker-b"),
		)
	})

	t.Run("rejects invalid specs and profile names", func(t *testing.T) {
		cases := []struct {
			name    string
			spec    func() *config.ClusterSpec
			wantErr string
		}{
			{
				name:    "nil spec",
				spec:    func() *config.ClusterSpec { return nil },
				wantErr: "must not be nil",
			},
			{
				name: "slash in profile name",
				spec: func() *config.ClusterSpec {
					s := config.DefaultSpec()
					s.Security.AppArmorUsernsProfiles = []string{"bad/path"}
					return &s
				},
				wantErr: "invalid cluster spec",
			},
			{
				name: "leading dash in profile name",
				spec: func() *config.ClusterSpec {
					s := config.DefaultSpec()
					s.Security.AppArmorUsernsProfiles = []string{"-leading"}
					return &s
				},
				wantErr: "invalid cluster spec",
			},
			{
				name: "double dot traversal in profile name",
				spec: func() *config.ClusterSpec {
					s := config.DefaultSpec()
					s.Security.AppArmorUsernsProfiles = []string{"a..b"}
					return &s
				},
				wantErr: "..",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := RenderAppArmorProfiles(tc.spec())
				require.ErrorContains(t, err, tc.wantErr)
				_, err = RenderAppArmorLoaderUnit(tc.spec())
				require.ErrorContains(t, err, tc.wantErr)
			})
		}

		// Direct validation coverage for empty, oversized, and disallowed characters.
		require.ErrorContains(t, validateAppArmorProfileName(""), "length")
		require.ErrorContains(t, validateAppArmorProfileName(strings.Repeat("a", maxAppArmorNameLen+1)), "length")
		require.ErrorContains(t, validateAppArmorProfileName("bad!char"), "disallowed")
	})
}

func joinValidations(vals []celValidationSpec) string {
	exprs := make([]string, 0, len(vals))
	for _, v := range vals {
		exprs = append(exprs, v.Expression)
	}
	return strings.Join(exprs, "\n")
}
