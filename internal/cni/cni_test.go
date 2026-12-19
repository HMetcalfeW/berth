package cni

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/transport"
)

func testClusterSpec(t *testing.T) *config.ClusterSpec {
	t.Helper()
	spec := config.DefaultSpec()
	require.NoError(t, spec.Validate())
	return &spec
}

func testExposedClusterSpec(t *testing.T) *config.ClusterSpec {
	t.Helper()
	spec := testClusterSpec(t)
	spec.Security.NamespacePSA = []config.NamespacePSASpec{
		{Name: "apps", Enforce: config.PSALevelRestricted},
		{Name: "edge", Enforce: config.PSALevelBaseline},
	}
	spec.Security.PolicyLock.ExtraNamespaces = []string{"audit-ns"}
	spec.Network.ExposedServices = []config.ExposedServiceSpec{
		{
			Name:                  "echo-app",
			VIP:                   "10.99.1.10",
			BackendNamespace:      "apps",
			BackendServiceAccount: "echo-sa",
			DNSName:               "echo.cluster.internal",
			Selector:              map[string]string{"app": "echo", "tier": "web"},
			AllowedPeerCIDRs:      []string{"10.99.0.254/32", "10.99.0.10/32"},
			Ports: []config.ServicePortSpec{
				{Name: "https", Port: 443, TargetPort: "8443", Protocol: "TCP"},
				{Name: "alt-https", Port: 8443, TargetPort: "8443", Protocol: "TCP"},
			},
		},
		{
			Name:                  "metrics-app",
			VIP:                   "10.99.1.11",
			BackendNamespace:      "apps",
			BackendServiceAccount: "metrics-sa",
			DNSName:               "metrics.cluster.internal",
			Selector:              map[string]string{"app": "metrics"},
			AllowedPeerCIDRs:      []string{"10.99.0.254/32"},
			Ports: []config.ServicePortSpec{
				{Name: "udp-metrics", Port: 9100, TargetPort: "9100", Protocol: "UDP"},
			},
		},
		{
			Name:                  "edge-gateway",
			VIP:                   "10.99.1.12",
			BackendNamespace:      "edge",
			BackendServiceAccount: "edge-sa",
			DNSName:               "edge.cluster.internal",
			Selector:              map[string]string{"app": "edge-gw"},
			AllowedPeerCIDRs:      []string{"10.99.0.10/32"},
			Ports: []config.ServicePortSpec{
				{Name: "gw", Port: 8080, TargetPort: "http-alt", Protocol: "TCP"},
			},
		},
	}
	spec.ApplyDefaults()
	require.NoError(t, spec.Validate())
	return spec
}

func testActiveLease() transport.LeaseTuple {
	return transport.LeaseTuple{
		BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
		VMNetGateway: netip.MustParseAddr("192.168.64.1"),
		VMIP:         netip.MustParseAddr("192.168.64.5"),
	}
}

func decodeYAMLStream(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []map[string]any
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		if len(doc) > 0 {
			docs = append(docs, doc)
		}
	}
	return docs
}

// assertCiliumPolicyInvariants verifies Cilium rule_validation.go invariants across
// every decoded CiliumClusterwideNetworkPolicy, CiliumNetworkPolicy, and NetworkPolicy.
func assertCiliumPolicyInvariants(t *testing.T, docs []map[string]any) {
	t.Helper()
	for idx, doc := range docs {
		kind, _ := doc["kind"].(string)
		switch kind {
		case kindCiliumCCNP:
			specs, ok := doc["specs"].([]any)
			require.Truef(t, ok && len(specs) > 0, "doc[%d] CCNP must declare non-empty specs[]", idx)
			for sIdx, rawSpec := range specs {
				specMap, ok := rawSpec.(map[string]any)
				require.Truef(t, ok, "doc[%d].specs[%d] must be a mapping", idx, sIdx)
				assertCiliumRuleSpecInvariants(t, specMap, idx, sIdx)
			}
		case kindCiliumCNP:
			specMap, ok := doc["spec"].(map[string]any)
			require.Truef(t, ok, "doc[%d] CNP must declare spec mapping", idx)
			assertCiliumRuleSpecInvariants(t, specMap, idx, 0)
		case kindK8sNetPol:
			specMap, ok := doc["spec"].(map[string]any)
			require.Truef(t, ok, "doc[%d] NetworkPolicy must declare spec mapping", idx)
			policyTypes, ok := specMap["policyTypes"].([]any)
			require.Truef(t, ok && len(policyTypes) > 0, "doc[%d] NetworkPolicy must declare policyTypes", idx)
		}
	}
}

func assertCiliumRuleSpecInvariants(t *testing.T, specMap map[string]any, docIdx, specIdx int) {
	t.Helper()

	// Verify no empty allow rules and no combined CIDR/entity/endpoint selectors.
	if rawIngress, ok := specMap["ingress"]; ok {
		rules, ok := rawIngress.([]any)
		require.Truef(t, ok && len(rules) > 0, "doc[%d].specs[%d] Cilium ingress allow must not be empty", docIdx, specIdx)
		for rIdx, rawRule := range rules {
			rule, ok := rawRule.(map[string]any)
			require.Truef(t, ok && len(rule) > 0, "doc[%d].specs[%d].ingress[%d] must not be empty", docIdx, specIdx, rIdx)
			assertDisjointSourceSelectors(t, rule, docIdx, specIdx, "ingress", rIdx)
			assertCIDRSetContainment(t, rule["fromCIDRSet"], docIdx, specIdx, "ingress", rIdx)
		}
	}
	if rawEgress, ok := specMap["egress"]; ok {
		rules, ok := rawEgress.([]any)
		require.Truef(t, ok && len(rules) > 0, "doc[%d].specs[%d] Cilium egress allow must not be empty", docIdx, specIdx)
		for rIdx, rawRule := range rules {
			rule, ok := rawRule.(map[string]any)
			require.Truef(t, ok && len(rule) > 0, "doc[%d].specs[%d].egress[%d] must not be empty", docIdx, specIdx, rIdx)
			assertDisjointDestSelectors(t, rule, docIdx, specIdx, "egress", rIdx)
			assertCIDRSetContainment(t, rule["toCIDRSet"], docIdx, specIdx, "egress", rIdx)
		}
	}
	if rawIngressDeny, ok := specMap["ingressDeny"]; ok {
		rules, ok := rawIngressDeny.([]any)
		require.Truef(t, ok && len(rules) > 0, "doc[%d].specs[%d] ingressDeny must not be empty", docIdx, specIdx)
		for rIdx, rawRule := range rules {
			rule, ok := rawRule.(map[string]any)
			require.Truef(t, ok && len(rule) > 0, "doc[%d].specs[%d].ingressDeny[%d] must not be empty", docIdx, specIdx, rIdx)
			assertDisjointSourceSelectors(t, rule, docIdx, specIdx, "ingressDeny", rIdx)
			assertCIDRSetContainment(t, rule["fromCIDRSet"], docIdx, specIdx, "ingressDeny", rIdx)
		}
	}
	if rawEgressDeny, ok := specMap["egressDeny"]; ok {
		rules, ok := rawEgressDeny.([]any)
		require.Truef(t, ok && len(rules) > 0, "doc[%d].specs[%d] egressDeny must not be empty", docIdx, specIdx)
		for rIdx, rawRule := range rules {
			rule, ok := rawRule.(map[string]any)
			require.Truef(t, ok && len(rule) > 0, "doc[%d].specs[%d].egressDeny[%d] must not be empty", docIdx, specIdx, rIdx)
			assertDisjointDestSelectors(t, rule, docIdx, specIdx, "egressDeny", rIdx)
			assertCIDRSetContainment(t, rule["toCIDRSet"], docIdx, specIdx, "egressDeny", rIdx)
		}
	}
}

func assertDisjointSourceSelectors(t *testing.T, rule map[string]any, docIdx, specIdx int, field string, ruleIdx int) {
	t.Helper()
	hasCIDR := rule["fromCIDRSet"] != nil || rule["fromCIDR"] != nil
	hasEntities := rule["fromEntities"] != nil
	hasEndpoints := rule["fromEndpoints"] != nil
	count := 0
	if hasCIDR {
		count++
	}
	if hasEntities {
		count++
	}
	if hasEndpoints {
		count++
	}
	assert.LessOrEqualf(t, count, 1, "doc[%d].specs[%d].%s[%d] combines CIDR/entity/endpoint selectors", docIdx, specIdx, field, ruleIdx)
}

func assertDisjointDestSelectors(t *testing.T, rule map[string]any, docIdx, specIdx int, field string, ruleIdx int) {
	t.Helper()
	hasCIDR := rule["toCIDRSet"] != nil || rule["toCIDR"] != nil
	hasEntities := rule["toEntities"] != nil
	hasEndpoints := rule["toEndpoints"] != nil
	count := 0
	if hasCIDR {
		count++
	}
	if hasEntities {
		count++
	}
	if hasEndpoints {
		count++
	}
	assert.LessOrEqualf(t, count, 1, "doc[%d].specs[%d].%s[%d] combines CIDR/entity/endpoint selectors", docIdx, specIdx, field, ruleIdx)
}

func assertCIDRSetContainment(t *testing.T, raw any, docIdx, specIdx int, field string, ruleIdx int) {
	t.Helper()
	if raw == nil {
		return
	}
	items, ok := raw.([]any)
	require.Truef(t, ok && len(items) > 0, "doc[%d].specs[%d].%s[%d] CIDRSet must be a non-empty list", docIdx, specIdx, field, ruleIdx)
	for i, rawItem := range items {
		entry, ok := rawItem.(map[string]any)
		require.Truef(t, ok, "doc[%d].specs[%d].%s[%d].cidrSet[%d] must be a mapping", docIdx, specIdx, field, ruleIdx, i)
		parentStr, ok := entry["cidr"].(string)
		require.Truef(t, ok, "doc[%d].specs[%d].%s[%d].cidrSet[%d] missing cidr", docIdx, specIdx, field, ruleIdx, i)
		parent, err := netip.ParsePrefix(parentStr)
		require.NoErrorf(t, err, "invalid parent CIDR %q", parentStr)
		require.True(t, parent.Addr().Is4())
		require.Equal(t, parent.Masked(), parent, "parent CIDR %q must be canonical", parentStr)

		rawExcepts, hasExcept := entry["except"]
		if !hasExcept {
			continue
		}
		exceptList, ok := rawExcepts.([]any)
		require.Truef(t, ok, "except under %s must be a list", parentStr)
		for _, rawEx := range exceptList {
			exStr, ok := rawEx.(string)
			require.True(t, ok)
			ex, err := netip.ParsePrefix(exStr)
			require.NoErrorf(t, err, "invalid except CIDR %q", exStr)
			require.True(t, ex.Addr().Is4())
			require.Equal(t, ex.Masked(), ex, "except CIDR %q must be canonical", exStr)
			assert.Truef(t, strictlyContains(parent, ex),
				"Cilium rule_validation violation: except %s is not strictly contained in parent %s", ex, parent)
		}
	}
}

func TestRenderCiliumValues(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name               string
		mutate             func(s *config.ClusterSpec)
		wantMTU            int
		wantPodCIDR        string
		wantK8sServiceHost string
		wantSocketLBHostNS bool
	}{
		{
			name:               "default lan-only profile",
			mutate:             func(_ *config.ClusterSpec) {},
			wantMTU:            config.DefaultLANMTU,
			wantPodCIDR:        config.DefaultPodCIDR,
			wantK8sServiceHost: "10.99.0.1",
			wantSocketLBHostNS: false,
		},
		{
			name: "roaming-wg profile with socketLB hostNamespaceOnly and custom CIDRs",
			mutate: func(s *config.ClusterSpec) {
				s.Network.Profile = config.ProfileRoamingWG
				s.Network.VPNCIDR = "10.98.0.0/24"
				s.Network.VIPPoolCIDR = "10.98.1.0/24"
				s.Kubernetes.PodCIDR = "10.44.0.0/16"
				s.Kubernetes.ServiceCIDR = "10.45.0.0/16"
				s.PKI.PermittedIPRanges = []string{"10.98.1.0/24"}
				s.Network.CNI.SocketLBHostNamespaceOnly = true
			},
			wantMTU:            config.DefaultRoamingMTU,
			wantPodCIDR:        "10.44.0.0/16",
			wantK8sServiceHost: "10.98.0.1",
			wantSocketLBHostNS: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spec := testClusterSpec(t)
			tc.mutate(spec)
			require.NoError(t, spec.Validate())

			raw, err := RenderCiliumValues(spec)
			require.NoError(t, err)

			var parsed map[string]any
			require.NoError(t, yaml.Unmarshal(raw, &parsed))

			assert.Equal(t, map[string]any{"replicas": 1, "hostNetwork": true}, parsed["operator"])
			assert.Equal(t, map[string]any{"allow-localhost": "auto"}, parsed["extraConfig"])
			assert.Equal(t, map[string]any{"enabled": false}, parsed["envoy"])
			assert.Equal(t, true, parsed["l7Proxy"])
			assert.Equal(t, map[string]any{"mode": "kubernetes"}, parsed["ipam"])
			assert.Equal(t, "native", parsed["routingMode"])
			assert.Equal(t, false, parsed["autoDirectNodeRoutes"])
			assert.Equal(t, tc.wantPodCIDR, parsed["ipv4NativeRoutingCIDR"])
			assert.Equal(t, tc.wantMTU, parsed["MTU"])
			assert.Equal(t, true, parsed["kubeProxyReplacement"])
			assert.Equal(t, tc.wantK8sServiceHost, parsed["k8sServiceHost"])
			assert.Equal(t, "6443", parsed["k8sServicePort"])
			assert.Equal(t, []any{"wg0"}, parsed["devices"])
			assert.Equal(t, true, parsed["enableIPv4Masquerade"])
			assert.Equal(t, map[string]any{
				"masquerade":          false,
				"hostLegacyRouting":   true,
				"lbExternalClusterIP": false,
			}, parsed["bpf"])
			assert.Equal(t, map[string]any{"hostNamespaceOnly": tc.wantSocketLBHostNS}, parsed["socketLB"])
			assert.Equal(t, map[string]any{"enabled": false}, parsed["l2announcements"])
			assert.Equal(t, map[string]any{"enabled": false}, parsed["bgpControlPlane"])
			assert.Equal(t, map[string]any{"enabled": false}, parsed["encryption"])
			assert.Equal(t, map[string]any{
				"enableTransparentMode": true,
				"dnsRejectResponseCode": "nameError",
			}, parsed["dnsProxy"])
			assert.Equal(t, map[string]any{"secretSync": map[string]any{"enabled": false}}, parsed["tls"])
			assert.Equal(t, map[string]any{"enabled": true, "relay": map[string]any{"enabled": false}}, parsed["hubble"])
			assert.NotContains(t, parsed, "nodePort")
		})
	}

	t.Run("rejects nil or invalid spec", func(t *testing.T) {
		t.Parallel()
		_, err := RenderCiliumValues(nil)
		require.Error(t, err)

		bad := testClusterSpec(t)
		bad.Kubernetes.PodCIDR = "not-a-cidr"
		_, err = RenderCiliumValues(bad)
		require.Error(t, err)
	})
}

func TestBuildParentContainedCIDRSet(t *testing.T) {
	t.Parallel()

	t.Run("routes excepts strictly to containing parents and deduplicates", func(t *testing.T) {
		t.Parallel()
		parents := []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("172.16.0.0/12"),
			netip.MustParsePrefix("192.168.0.0/16"),
			netip.MustParsePrefix("192.168.0.0/16"), // duplicate parent
			netip.MustParsePrefix("fd00::/8"),       // ignored IPv6
			{},                                      // ignored invalid
		}
		excepts := []netip.Prefix{
			netip.MustParsePrefix("10.42.0.0/16"),
			netip.MustParsePrefix("10.42.0.0/16"), // duplicate except
			netip.MustParsePrefix("172.16.5.0/24"),
			netip.MustParsePrefix("192.168.10.1/32"),
			netip.MustParsePrefix("198.51.100.1/32"), // outside all parents
			netip.MustParsePrefix("fd00::1/128"),     // ignored IPv6
			{},                                       // ignored invalid
		}

		got := buildParentContainedCIDRSet(parents, excepts)
		require.Len(t, got, 3)
		assert.Equal(t, cidrRule{CIDR: "10.0.0.0/8", Except: []string{"10.42.0.0/16"}}, got[0])
		assert.Equal(t, cidrRule{CIDR: "172.16.0.0/12", Except: []string{"172.16.5.0/24"}}, got[1])
		assert.Equal(t, cidrRule{CIDR: "192.168.0.0/16", Except: []string{"192.168.10.1/32"}}, got[2])
	})

	t.Run("omits parent wholly covered by an except", func(t *testing.T) {
		t.Parallel()
		parents := []netip.Prefix{
			netip.MustParsePrefix("10.42.0.0/16"),
			netip.MustParsePrefix("192.168.1.0/24"),
		}
		excepts := []netip.Prefix{
			netip.MustParsePrefix("10.42.0.0/16"),
			netip.MustParsePrefix("192.168.0.0/16"),
		}
		got := buildParentContainedCIDRSet(parents, excepts)
		assert.Empty(t, got)
	})

	t.Run("sorts prefixes deterministically when base addresses match", func(t *testing.T) {
		t.Parallel()
		p16 := netip.MustParsePrefix("10.42.0.0/16")
		p24 := netip.MustParsePrefix("10.42.0.0/24")
		assert.Equal(t, -1, comparePrefixes(p16, p24))
		assert.Equal(t, 1, comparePrefixes(p24, p16))
		assert.Equal(t, 0, comparePrefixes(p16, p16))
	})
}

func TestRenderLBIPPool(t *testing.T) {
	t.Parallel()

	spec := testClusterSpec(t)
	raw, err := RenderLBIPPool(spec)
	require.NoError(t, err)

	docs := decodeYAMLStream(t, raw)
	require.Len(t, docs, 1)
	doc := docs[0]
	assert.Equal(t, ciliumV2APIVersion, doc["apiVersion"])
	assert.Equal(t, kindCiliumLBIPPool, doc["kind"])
	meta := doc["metadata"].(map[string]any)
	assert.Equal(t, LBIPPoolName, meta["name"])
	specMap := doc["spec"].(map[string]any)
	assert.Equal(t, []any{map[string]any{"cidr": config.DefaultVIPPoolCIDR}}, specMap["blocks"])
	assert.Equal(t, map[string]any{
		"matchLabels": map[string]any{ExposureServiceLabelKey: ExposureServiceLabelVal},
	}, specMap["serviceSelector"])

	_, err = RenderLBIPPool(nil)
	require.Error(t, err)
}

func TestRenderDenyExternalIngressCCNP(t *testing.T) {
	t.Parallel()

	t.Run("pre-lease without exposed services requires pod namespace Exists", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)
		raw, err := RenderDenyExternalIngressCCNP(spec, transport.LeaseTuple{})
		require.NoError(t, err)

		docs := decodeYAMLStream(t, raw)
		require.Len(t, docs, 1)
		assertCiliumPolicyInvariants(t, docs)

		specs := docs[0]["specs"].([]any)
		require.Len(t, specs, 1)
		s0 := specs[0].(map[string]any)
		assert.Equal(t, map[string]any{
			"matchExpressions": []any{
				map[string]any{"key": ciliumNamespaceLabel, "operator": "Exists"},
			},
		}, s0["endpointSelector"])
		assert.Equal(t, map[string]any{"ingress": false}, s0["enableDefaultDeny"])
		deny := s0["ingressDeny"].([]any)
		require.Len(t, deny, 2)
		assert.Equal(t, []any{
			map[string]any{"cidr": "10.99.0.0/24", "except": []any{"10.99.0.1/32"}},
			map[string]any{"cidr": "192.0.2.0/24"},
		}, deny[0].(map[string]any)["fromCIDRSet"])
		assert.Equal(t, []any{"world"}, deny[1].(map[string]any)["fromEntities"])
	})

	t.Run("active lease with exposed services partitions by namespace, SA, and selector labels", func(t *testing.T) {
		t.Parallel()
		spec := testExposedClusterSpec(t)
		lease := testActiveLease()
		raw, err := RenderDenyExternalIngressCCNP(spec, lease)
		require.NoError(t, err)

		docs := decodeYAMLStream(t, raw)
		require.Len(t, docs, 1)
		assertCiliumPolicyInvariants(t, docs)

		specs := docs[0]["specs"].([]any)
		// Spec 0: non-exposed namespaces
		// Apps: 1 non-exposed SA spec + 2 echo-sa label specs (app, tier) + 1 metrics-sa label spec (app)
		// Edge: 1 non-exposed SA spec + 1 edge-sa label spec (app)
		require.Len(t, specs, 7)

		// Spec 0: namespaces Exist and NotIn [apps, edge].
		s0Sel := specs[0].(map[string]any)["endpointSelector"].(map[string]any)
		assert.Equal(t, []any{
			map[string]any{"key": ciliumNamespaceLabel, "operator": "Exists"},
			map[string]any{"key": ciliumNamespaceLabel, "operator": "NotIn", "values": []any{"apps", "edge"}},
		}, s0Sel["matchExpressions"])

		// Spec 1: apps namespace excluding [echo-sa, metrics-sa].
		s1Sel := specs[1].(map[string]any)["endpointSelector"].(map[string]any)
		assert.Equal(t, map[string]any{ciliumNamespaceLabel: "apps"}, s1Sel["matchLabels"])
		assert.Equal(t, []any{
			map[string]any{
				"key":      ciliumServiceAccountLabel,
				"operator": "NotIn",
				"values":   []any{"echo-sa", "metrics-sa"},
			},
		}, s1Sel["matchExpressions"])

		// Spec 2 & 3: apps/echo-sa sibling pods differing on app or tier.
		s2Sel := specs[2].(map[string]any)["endpointSelector"].(map[string]any)
		assert.Equal(t, map[string]any{
			ciliumNamespaceLabel:      "apps",
			ciliumServiceAccountLabel: "echo-sa",
		}, s2Sel["matchLabels"])
		assert.Equal(t, []any{
			map[string]any{"key": "k8s:app", "operator": "NotIn", "values": []any{"echo"}},
		}, s2Sel["matchExpressions"])

		s3Sel := specs[3].(map[string]any)["endpointSelector"].(map[string]any)
		assert.Equal(t, []any{
			map[string]any{"key": "k8s:tier", "operator": "NotIn", "values": []any{"web"}},
		}, s3Sel["matchExpressions"])

		deny0 := specs[0].(map[string]any)["ingressDeny"].([]any)[0].(map[string]any)["fromCIDRSet"]
		assert.Equal(t, []any{
			map[string]any{"cidr": "10.99.0.0/24", "except": []any{"10.99.0.1/32"}},
			map[string]any{"cidr": "192.168.64.0/24", "except": []any{"192.168.64.5/32"}},
			map[string]any{"cidr": "192.0.2.0/24"},
		}, deny0)
	})

	t.Run("rejects incomplete, overlapping, or invalid leases directly", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)

		_, err := RenderDenyExternalIngressCCNP(nil, transport.LeaseTuple{})
		require.Error(t, err)

		badLeases := []struct {
			name  string
			lease transport.LeaseTuple
		}{
			{
				name: "missing vmNetGateway and vmIP",
				lease: transport.LeaseTuple{
					BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
				},
			},
			{
				name: "vmIP outside bridgeSubnet",
				lease: transport.LeaseTuple{
					BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
					VMNetGateway: netip.MustParseAddr("192.168.64.1"),
					VMIP:         netip.MustParseAddr("10.99.0.50"),
				},
			},
			{
				name: "bridgeSubnet overlaps lanCIDR",
				lease: transport.LeaseTuple{
					BridgeSubnet: netip.MustParsePrefix("192.0.2.0/24"),
					VMNetGateway: netip.MustParseAddr("192.0.2.1"),
					VMIP:         netip.MustParseAddr("192.0.2.5"),
				},
			},
			{
				name: "ipv6 bridgeSubnet",
				lease: transport.LeaseTuple{
					BridgeSubnet: netip.MustParsePrefix("fd00::/64"),
					VMNetGateway: netip.MustParseAddr("fd00::1"),
					VMIP:         netip.MustParseAddr("fd00::5"),
				},
			},
			{
				name: "vmIP equals gateway",
				lease: transport.LeaseTuple{
					BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
					VMNetGateway: netip.MustParseAddr("192.168.64.1"),
					VMIP:         netip.MustParseAddr("192.168.64.1"),
				},
			},
		}
		for _, tc := range badLeases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := RenderDenyExternalIngressCCNP(spec, tc.lease)
				require.Error(t, err)
			})
		}
	})
}

func matchesEndpointSelector(labels map[string]string, sel map[string]any) bool {
	if rawMatchLabels, ok := sel["matchLabels"].(map[string]any); ok {
		for k, v := range rawMatchLabels {
			want, _ := v.(string)
			got, exists := labels[k]
			if !exists || got != want {
				return false
			}
		}
	}
	if rawExprs, ok := sel["matchExpressions"].([]any); ok {
		for _, rawExpr := range rawExprs {
			expr := rawExpr.(map[string]any)
			key := expr["key"].(string)
			op := expr["operator"].(string)
			val, exists := labels[key]
			switch op {
			case "Exists":
				if !exists {
					return false
				}
			case "NotIn":
				vals := expr["values"].([]any)
				if exists {
					for _, rawV := range vals {
						if val == rawV.(string) {
							return false
						}
					}
				}
			default:
				return false
			}
		}
	}
	return true
}

func matchesAnyCCNPSpec(t *testing.T, ccnpDoc map[string]any, labels map[string]string) bool {
	t.Helper()
	specs, ok := ccnpDoc["specs"].([]any)
	require.True(t, ok)
	for _, rawSpec := range specs {
		sel := rawSpec.(map[string]any)["endpointSelector"].(map[string]any)
		if matchesEndpointSelector(labels, sel) {
			return true
		}
	}
	return false
}

func TestCCNPSelectorSymmetry(t *testing.T) {
	t.Parallel()

	t.Run("exposed pod exempt while same-SA sibling, non-exposed pod, and cross-NS SA denied; reserved endpoints untouched", func(t *testing.T) {
		t.Parallel()
		spec := testExposedClusterSpec(t)
		raw, err := RenderDenyExternalIngressCCNP(spec, testActiveLease())
		require.NoError(t, err)
		docs := decodeYAMLStream(t, raw)
		require.Len(t, docs, 1)
		assertCiliumPolicyInvariants(t, docs)
		ccnp := docs[0]

		cases := []struct {
			name       string
			labels     map[string]string
			wantDenied bool
		}{
			{
				name:       "reserved health endpoint without pod namespace is never matched",
				labels:     map[string]string{"reserved:health": ""},
				wantDenied: false,
			},
			{
				name: "exposed pod matching SA and all selector labels is exempt from CCNP",
				labels: map[string]string{
					ciliumNamespaceLabel:      "apps",
					ciliumServiceAccountLabel: "echo-sa",
					"k8s:app":                 "echo",
					"k8s:tier":                "web",
				},
				wantDenied: false,
			},
			{
				name: "sibling pod with same SA and different tier label is denied by CCNP",
				labels: map[string]string{
					ciliumNamespaceLabel:      "apps",
					ciliumServiceAccountLabel: "echo-sa",
					"k8s:app":                 "echo",
					"k8s:tier":                "worker",
				},
				wantDenied: true,
			},
			{
				name: "sibling pod with same SA and missing tier label is denied by CCNP",
				labels: map[string]string{
					ciliumNamespaceLabel:      "apps",
					ciliumServiceAccountLabel: "echo-sa",
					"k8s:app":                 "echo",
				},
				wantDenied: true,
			},
			{
				name: "sibling pod with same SA and different app label is denied by CCNP",
				labels: map[string]string{
					ciliumNamespaceLabel:      "apps",
					ciliumServiceAccountLabel: "echo-sa",
					"k8s:app":                 "sidecar",
					"k8s:tier":                "web",
				},
				wantDenied: true,
			},
			{
				name: "non-exposed pod in same namespace with spoofed selector labels is denied by CCNP",
				labels: map[string]string{
					ciliumNamespaceLabel:      "apps",
					ciliumServiceAccountLabel: "other-sa",
					"k8s:app":                 "echo",
					"k8s:tier":                "web",
				},
				wantDenied: true,
			},
			{
				name: "same-named SA in different namespace is denied by CCNP",
				labels: map[string]string{
					ciliumNamespaceLabel:      "default",
					ciliumServiceAccountLabel: "echo-sa",
					"k8s:app":                 "echo",
					"k8s:tier":                "web",
				},
				wantDenied: true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tc.wantDenied, matchesAnyCCNPSpec(t, ccnp, tc.labels))
			})
		}
	})

	t.Run("multiple exposed services sharing same namespace and SA stay exempt while third sibling is denied", func(t *testing.T) {
		t.Parallel()
		spec := testExposedClusterSpec(t)
		spec.Network.ExposedServices[1].BackendServiceAccount = "echo-sa"
		spec.Network.ExposedServices[1].Selector = map[string]string{"app": "metrics"}
		require.NoError(t, spec.Validate())

		raw, err := RenderDenyExternalIngressCCNP(spec, testActiveLease())
		require.NoError(t, err)
		docs := decodeYAMLStream(t, raw)
		assertCiliumPolicyInvariants(t, docs)
		ccnp := docs[0]

		// First exposed service (app=echo, tier=web) is exempt.
		assert.False(t, matchesAnyCCNPSpec(t, ccnp, map[string]string{
			ciliumNamespaceLabel:      "apps",
			ciliumServiceAccountLabel: "echo-sa",
			"k8s:app":                 "echo",
			"k8s:tier":                "web",
		}))
		// Second exposed service (app=metrics) sharing echo-sa is also exempt.
		assert.False(t, matchesAnyCCNPSpec(t, ccnp, map[string]string{
			ciliumNamespaceLabel:      "apps",
			ciliumServiceAccountLabel: "echo-sa",
			"k8s:app":                 "metrics",
		}))
		// Unrelated sibling sharing echo-sa is denied.
		assert.True(t, matchesAnyCCNPSpec(t, ccnp, map[string]string{
			ciliumNamespaceLabel:      "apps",
			ciliumServiceAccountLabel: "echo-sa",
			"k8s:app":                 "worker",
		}))
		// Partial match of first service (app=echo, missing tier) is denied.
		assert.True(t, matchesAnyCCNPSpec(t, ccnp, map[string]string{
			ciliumNamespaceLabel:      "apps",
			ciliumServiceAccountLabel: "echo-sa",
			"k8s:app":                 "echo",
		}))
	})

	t.Run("subsuming selectors under same SA prune redundant clauses and SA-only selector returns nil", func(t *testing.T) {
		t.Parallel()
		svcs := []config.ExposedServiceSpec{
			{Name: "b-broad", Selector: map[string]string{"app": "echo"}},
			{Name: "a-narrow", Selector: map[string]string{"app": "echo", "tier": "web"}},
		}
		clauses := buildSiblingDenyClauses(svcs)
		require.Len(t, clauses, 1)
		assert.Equal(t, []labelSelectorRequirement{
			{Key: "k8s:app", Operator: "NotIn", Values: []string{"echo"}},
		}, clauses[0])

		saOnly := []config.ExposedServiceSpec{
			{Name: "sa-only", Selector: map[string]string{k8sServiceAccountLabel: "echo-sa"}},
		}
		assert.Nil(t, buildSiblingDenyClauses(saOnly))
	})

	t.Run("internal egress CCNP excludes reserved endpoints and kube-system coredns only", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)
		raw, err := RenderDenyInternalEgressCCNP(spec)
		require.NoError(t, err)
		ccnp := decodeYAMLStream(t, raw)[0]

		assert.False(t, matchesAnyCCNPSpec(t, ccnp, map[string]string{"reserved:health": ""}))
		assert.False(t, matchesAnyCCNPSpec(t, ccnp, map[string]string{
			ciliumNamespaceLabel:      KubeSystemNamespace,
			ciliumServiceAccountLabel: coreDNSServiceAccount,
		}))
		assert.True(t, matchesAnyCCNPSpec(t, ccnp, map[string]string{
			ciliumNamespaceLabel:      KubeSystemNamespace,
			ciliumServiceAccountLabel: "other-sa",
			"k8s:k8s-app":             "kube-dns",
		}))
		assert.True(t, matchesAnyCCNPSpec(t, ccnp, map[string]string{
			ciliumNamespaceLabel:      DefaultNamespace,
			ciliumServiceAccountLabel: coreDNSServiceAccount,
		}))
	})
}

func TestRenderDenyInternalEgressCCNP(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name              string
		mutate            func(s *config.ClusterSpec)
		wantExceptByCIDR  map[string][]any
		wantContainsCIDRs []string
	}{
		{
			name:   "default 10.x cluster CIDRs",
			mutate: func(_ *config.ClusterSpec) {},
			wantExceptByCIDR: map[string][]any{
				"10.0.0.0/8": {"10.42.0.0/16", "10.43.0.0/16", "10.99.0.1/32", "10.99.1.0/24"},
			},
			wantContainsCIDRs: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "192.0.2.0/24"},
		},
		{
			name: "mixed 10.x, 172.16.x, and 192.168.x cluster CIDRs",
			mutate: func(s *config.ClusterSpec) {
				s.Kubernetes.PodCIDR = "172.16.10.0/24"
				s.Kubernetes.ServiceCIDR = "192.168.20.0/24"
				s.Network.VPNCIDR = "10.99.0.0/24"
				s.Network.VIPPoolCIDR = "172.16.30.0/24"
				s.Network.LANCIDR = "192.168.1.0/24"
				s.PKI.PermittedIPRanges = []string{"172.16.30.0/24"}
			},
			wantExceptByCIDR: map[string][]any{
				"10.0.0.0/8":     {"10.99.0.1/32"},
				"172.16.0.0/12":  {"172.16.10.0/24", "172.16.30.0/24"},
				"192.168.0.0/16": {"192.168.20.0/24"},
			},
			wantContainsCIDRs: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "192.168.1.0/24"},
		},
		{
			name: "192.168.x cluster CIDRs with lanCIDR matching static RFC1918 parent",
			mutate: func(s *config.ClusterSpec) {
				s.Kubernetes.PodCIDR = "192.168.40.0/24"
				s.Kubernetes.ServiceCIDR = "192.168.50.0/24"
				s.Network.VPNCIDR = "192.168.99.0/24"
				s.Network.VIPPoolCIDR = "192.168.100.0/24"
				s.Network.LANCIDR = "172.16.0.0/12"
				s.PKI.PermittedIPRanges = []string{"192.168.100.0/24"}
			},
			wantExceptByCIDR: map[string][]any{
				"192.168.0.0/16": {"192.168.40.0/24", "192.168.50.0/24", "192.168.99.1/32", "192.168.100.0/24"},
			},
			wantContainsCIDRs: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spec := testClusterSpec(t)
			tc.mutate(spec)
			require.NoError(t, spec.Validate())

			raw, err := RenderDenyInternalEgressCCNP(spec)
			require.NoError(t, err)
			assert.NotContains(t, string(raw), "k8s-app")

			docs := decodeYAMLStream(t, raw)
			require.Len(t, docs, 1)
			assertCiliumPolicyInvariants(t, docs)

			specs := docs[0]["specs"].([]any)
			require.Len(t, specs, 2)

			// Verify 2-spec SA-keyed CoreDNS exclusion with pod-namespace Exists guard.
			s0 := specs[0].(map[string]any)
			assert.Equal(t, map[string]any{"egress": false}, s0["enableDefaultDeny"])
			assert.Equal(t, []any{
				map[string]any{
					"key":      ciliumNamespaceLabel,
					"operator": "Exists",
				},
				map[string]any{
					"key":      ciliumNamespaceLabel,
					"operator": "NotIn",
					"values":   []any{KubeSystemNamespace},
				},
			}, s0["endpointSelector"].(map[string]any)["matchExpressions"])

			s1 := specs[1].(map[string]any)
			assert.Equal(t, map[string]any{"egress": false}, s1["enableDefaultDeny"])
			s1Sel := s1["endpointSelector"].(map[string]any)
			assert.Equal(t, map[string]any{ciliumNamespaceLabel: KubeSystemNamespace}, s1Sel["matchLabels"])
			assert.Equal(t, []any{
				map[string]any{
					"key":      ciliumServiceAccountLabel,
					"operator": "NotIn",
					"values":   []any{coreDNSServiceAccount},
				},
			}, s1Sel["matchExpressions"])

			egressDeny := s0["egressDeny"].([]any)
			require.Len(t, egressDeny, 2)

			cidrEntries := egressDeny[0].(map[string]any)["toCIDRSet"].([]any)
			gotCIDRs := make([]string, 0, len(cidrEntries))
			for _, rawItem := range cidrEntries {
				item := rawItem.(map[string]any)
				cidr := item["cidr"].(string)
				gotCIDRs = append(gotCIDRs, cidr)
				wantEx, hasWant := tc.wantExceptByCIDR[cidr]
				if hasWant {
					assert.Equal(t, wantEx, item["except"])
				} else {
					assert.Nil(t, item["except"], "unexpected except under %s", cidr)
				}
			}
			assert.Equal(t, tc.wantContainsCIDRs, gotCIDRs)

			// Verify separate host/remote-node SSH & kubelet port deny item.
			hostDeny := egressDeny[1].(map[string]any)
			assert.Equal(t, []any{"host", "remote-node"}, hostDeny["toEntities"])
			assert.Equal(t, []any{
				map[string]any{
					"ports": []any{
						map[string]any{"port": "22", "protocol": "TCP"},
						map[string]any{"port": "10250", "protocol": "TCP"},
					},
				},
			}, hostDeny["toPorts"])
		})
	}

	t.Run("rejects nil spec", func(t *testing.T) {
		t.Parallel()
		_, err := RenderDenyInternalEgressCCNP(nil)
		require.Error(t, err)
	})
}

func TestRenderDefaultDenyEgressNetPols(t *testing.T) {
	t.Parallel()

	spec := testExposedClusterSpec(t)
	raw, err := RenderDefaultDenyEgressNetPols(spec)
	require.NoError(t, err)

	// Confirm empty egress slice is explicitly serialized in YAML.
	assert.Contains(t, string(raw), "egress: []")
	assert.Contains(t, string(raw), "podSelector: {}")

	docs := decodeYAMLStream(t, raw)
	assertCiliumPolicyInvariants(t, docs)

	gotNamespaces := make([]string, 0, len(docs))
	for _, doc := range docs {
		assert.Equal(t, k8sNetPolAPIVersion, doc["apiVersion"])
		assert.Equal(t, kindK8sNetPol, doc["kind"])
		meta := doc["metadata"].(map[string]any)
		assert.Equal(t, DefaultDenyEgressNetPolName, meta["name"])
		gotNamespaces = append(gotNamespaces, meta["namespace"].(string))

		specMap := doc["spec"].(map[string]any)
		assert.Equal(t, []any{"Egress"}, specMap["policyTypes"])
		assert.Empty(t, specMap["egress"])
	}
	assert.Equal(t, []string{
		"apps",
		"audit-ns",
		"berth-system",
		"default",
		"edge",
		"kube-system",
	}, gotNamespaces)

	_, err = RenderDefaultDenyEgressNetPols(nil)
	require.Error(t, err)
}

func TestRenderCoreDNSEgressCNP(t *testing.T) {
	t.Parallel()

	raw, err := RenderCoreDNSEgressCNP(netip.MustParseAddr("192.168.64.1"))
	require.NoError(t, err)

	docs := decodeYAMLStream(t, raw)
	require.Len(t, docs, 1)
	assertCiliumPolicyInvariants(t, docs)

	doc := docs[0]
	assert.Equal(t, ciliumV2APIVersion, doc["apiVersion"])
	assert.Equal(t, kindCiliumCNP, doc["kind"])
	meta := doc["metadata"].(map[string]any)
	assert.Equal(t, CoreDNSEgressCNPName, meta["name"])
	assert.Equal(t, KubeSystemNamespace, meta["namespace"])

	specMap := doc["spec"].(map[string]any)
	assert.Equal(t, map[string]any{
		"matchLabels": map[string]any{k8sServiceAccountLabel: coreDNSServiceAccount},
	}, specMap["endpointSelector"])
	egress := specMap["egress"].([]any)
	require.Len(t, egress, 2)
	assert.Equal(t, []any{"kube-apiserver"}, egress[0].(map[string]any)["toEntities"])
	assert.Equal(t, []any{map[string]any{"cidr": "192.168.64.1/32"}}, egress[1].(map[string]any)["toCIDRSet"])
	assert.Equal(t, []any{
		map[string]any{
			"ports": []any{
				map[string]any{"port": "53", "protocol": "UDP"},
				map[string]any{"port": "53", "protocol": "TCP"},
			},
		},
	}, egress[1].(map[string]any)["toPorts"])

	for _, bad := range []netip.Addr{{}, netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("::1")} {
		_, err := RenderCoreDNSEgressCNP(bad)
		require.Error(t, err)
	}
}

func TestRenderLocalPathEgressCNP(t *testing.T) {
	t.Parallel()

	spec := testClusterSpec(t)
	spec.PKI.PrivateDomain = "lab.internal"
	require.NoError(t, spec.Validate())

	raw, err := RenderLocalPathEgressCNP(spec)
	require.NoError(t, err)

	docs := decodeYAMLStream(t, raw)
	require.Len(t, docs, 1)
	assertCiliumPolicyInvariants(t, docs)

	doc := docs[0]
	meta := doc["metadata"].(map[string]any)
	assert.Equal(t, LocalPathEgressCNPName, meta["name"])
	assert.Equal(t, KubeSystemNamespace, meta["namespace"])
	assert.Equal(t, KubeSystemNamespace, LocalPathNamespace)

	specMap := doc["spec"].(map[string]any)
	assert.Equal(t, map[string]any{
		"matchLabels": map[string]any{k8sServiceAccountLabel: localPathServiceAccount},
	}, specMap["endpointSelector"])

	egress := specMap["egress"].([]any)
	require.Len(t, egress, 2)
	assert.Equal(t, []any{"kube-apiserver"}, egress[0].(map[string]any)["toEntities"])
	dnsPorts := egress[1].(map[string]any)["toPorts"].([]any)[0].(map[string]any)
	assert.Equal(t, map[string]any{
		"dns": []any{
			map[string]any{"matchPattern": "**.cluster.local"},
			map[string]any{"matchPattern": "**.lab.internal"},
		},
	}, dnsPorts["rules"])

	_, err = RenderLocalPathEgressCNP(nil)
	require.Error(t, err)
}

func TestRenderExposedServicePolicies(t *testing.T) {
	t.Parallel()

	t.Run("empty exposed services returns nil", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)
		raw, err := RenderExposedServicePolicies(spec)
		require.NoError(t, err)
		assert.Nil(t, raw)
	})

	t.Run("renders Pod-scoped deny NetPol and SA-bound allow CNP per service", func(t *testing.T) {
		t.Parallel()
		spec := testExposedClusterSpec(t)
		raw, err := RenderExposedServicePolicies(spec)
		require.NoError(t, err)
		assert.Contains(t, string(raw), "ingress: []")

		docs := decodeYAMLStream(t, raw)
		require.Len(t, docs, 6)
		assertCiliumPolicyInvariants(t, docs)

		// First service: echo-app (deduplicates two ports sharing targetPort 8443/TCP).
		denyMeta := docs[0]["metadata"].(map[string]any)
		assert.Equal(t, kindK8sNetPol, docs[0]["kind"])
		assert.Equal(t, "berth-deny-ingress-echo-app", denyMeta["name"])
		assert.Equal(t, "apps", denyMeta["namespace"])
		denySpec := docs[0]["spec"].(map[string]any)
		assert.Equal(t, map[string]any{
			"matchLabels": map[string]any{"app": "echo", "tier": "web"},
		}, denySpec["podSelector"])
		assert.Equal(t, []any{"Ingress"}, denySpec["policyTypes"])
		assert.Empty(t, denySpec["ingress"])

		allowMeta := docs[1]["metadata"].(map[string]any)
		assert.Equal(t, kindCiliumCNP, docs[1]["kind"])
		assert.Equal(t, "berth-allow-ingress-echo-app", allowMeta["name"])
		assert.Equal(t, "apps", allowMeta["namespace"])
		allowSpec := docs[1]["spec"].(map[string]any)
		assert.Equal(t, map[string]any{
			"matchLabels": map[string]any{
				"app":                  "echo",
				"tier":                 "web",
				k8sServiceAccountLabel: "echo-sa",
			},
		}, allowSpec["endpointSelector"])
		ingress := allowSpec["ingress"].([]any)
		require.Len(t, ingress, 1)
		rule := ingress[0].(map[string]any)
		assert.Equal(t, []any{
			map[string]any{"cidr": "10.99.0.10/32"},
			map[string]any{"cidr": "10.99.0.254/32"},
		}, rule["fromCIDRSet"])
		assert.Equal(t, []any{
			map[string]any{
				"ports": []any{
					map[string]any{"port": "8443", "protocol": "TCP"},
				},
			},
		}, rule["toPorts"])

		// Third service: named targetPort preserved on edge-gateway.
		edgeAllow := docs[5]["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)
		assert.Equal(t, []any{
			map[string]any{
				"ports": []any{
					map[string]any{"port": "http-alt", "protocol": "TCP"},
				},
			},
		}, edgeAllow["toPorts"])
	})

	t.Run("produces byte-identical YAML regardless of ExposedServices or Ports order", func(t *testing.T) {
		t.Parallel()
		specA := testExposedClusterSpec(t)
		specA.Network.ExposedServices[0].Ports = []config.ServicePortSpec{
			{Name: "p-named-b", Port: 9001, TargetPort: "https-alt", Protocol: "TCP"},
			{Name: "p-named-a", Port: 9000, TargetPort: "http-alt", Protocol: "TCP"},
			{Name: "p-udp", Port: 443, TargetPort: "80", Protocol: "UDP"},
			{Name: "p-tcp", Port: 80, TargetPort: "80", Protocol: "TCP"},
			{Name: "p-high", Port: 8443, TargetPort: "8443", Protocol: "TCP"},
		}
		require.NoError(t, specA.Validate())

		specB := testExposedClusterSpec(t)
		specB.Network.ExposedServices[0].Ports = slices.Clone(specA.Network.ExposedServices[0].Ports)
		slices.Reverse(specB.Network.ExposedServices[0].Ports)
		slices.Reverse(specB.Network.ExposedServices)
		require.NoError(t, specB.Validate())

		expA, err := RenderExposedServicePolicies(specA)
		require.NoError(t, err)
		expB, err := RenderExposedServicePolicies(specB)
		require.NoError(t, err)
		assert.Equal(t, expA, expB)

		// Verify numeric ports sort ascending (80/TCP, 80/UDP, 8443/TCP) ahead of named ports.
		docs := decodeYAMLStream(t, expA)
		echoAllow := docs[1]["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)
		assert.Equal(t, []any{
			map[string]any{
				"ports": []any{
					map[string]any{"port": "80", "protocol": "TCP"},
					map[string]any{"port": "80", "protocol": "UDP"},
					map[string]any{"port": "8443", "protocol": "TCP"},
					map[string]any{"port": "http-alt", "protocol": "TCP"},
					map[string]any{"port": "https-alt", "protocol": "TCP"},
				},
			},
		}, echoAllow["toPorts"])

		allA, err := RenderAllPolicies(specA, testActiveLease())
		require.NoError(t, err)
		allB, err := RenderAllPolicies(specB, testActiveLease())
		require.NoError(t, err)
		assert.Equal(t, allA, allB)
	})

	t.Run("rejects nil spec", func(t *testing.T) {
		t.Parallel()
		_, err := RenderExposedServicePolicies(nil)
		require.Error(t, err)
	})
}

func TestRenderAllPolicies(t *testing.T) {
	t.Parallel()

	t.Run("complete active lease with exposed services", func(t *testing.T) {
		t.Parallel()
		spec := testExposedClusterSpec(t)
		raw, err := RenderAllPolicies(spec, testActiveLease())
		require.NoError(t, err)

		docs := decodeYAMLStream(t, raw)
		assertCiliumPolicyInvariants(t, docs)
		// 1 LBIPPool + 1 CoreDNS CNP + 1 local-path CNP + 6 default-deny NetPols + 2 CCNPs + 6 exposed policies = 17
		require.Len(t, docs, 17)

		assert.Equal(t, kindCiliumLBIPPool, docs[0]["kind"])
		assert.Equal(t, CoreDNSEgressCNPName, docs[1]["metadata"].(map[string]any)["name"])
		assert.Equal(t, LocalPathEgressCNPName, docs[2]["metadata"].(map[string]any)["name"])
		assert.Contains(t, string(raw), "192.168.64.1/32")
		assert.Contains(t, string(raw), "192.168.64.5/32")

		// Verify all exposed-service ingress deny/allow policies appear strictly BEFORE
		// berth-deny-external-ingress and berth-deny-internal-egress.
		extDenyIdx := -1
		intDenyIdx := -1
		exposedIndices := make([]int, 0, 6)
		for i, doc := range docs {
			name := doc["metadata"].(map[string]any)["name"].(string)
			switch {
			case name == DenyExternalIngressCCNPName:
				extDenyIdx = i
			case name == DenyInternalEgressCCNPName:
				intDenyIdx = i
			case strings.HasPrefix(name, "berth-deny-ingress-") || strings.HasPrefix(name, "berth-allow-ingress-"):
				exposedIndices = append(exposedIndices, i)
			}
		}
		require.Len(t, exposedIndices, 6)
		require.Positive(t, extDenyIdx)
		require.Greater(t, intDenyIdx, extDenyIdx)
		for _, idx := range exposedIndices {
			assert.Less(t, idx, extDenyIdx, "exposed-service policy doc[%d] must precede %s at doc[%d]", idx, DenyExternalIngressCCNPName, extDenyIdx)
		}
	})

	t.Run("empty pre-lease renders valid Cilium policies without bridgeSubnet", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)
		raw, err := RenderAllPolicies(spec, transport.LeaseTuple{})
		require.NoError(t, err)

		docs := decodeYAMLStream(t, raw)
		assertCiliumPolicyInvariants(t, docs)
		// 1 LBIPPool + 1 CoreDNS CNP + 1 local-path CNP + 3 default-deny NetPols + 2 CCNPs = 8
		require.Len(t, docs, 8)
		coreEgress := docs[1]["spec"].(map[string]any)["egress"].([]any)
		assert.Len(t, coreEgress, 1)
	})

	t.Run("rejects partial or invalid leases", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)

		badLeases := []struct {
			name  string
			lease transport.LeaseTuple
		}{
			{
				name: "missing vmIP",
				lease: transport.LeaseTuple{
					BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
					VMNetGateway: netip.MustParseAddr("192.168.64.1"),
				},
			},
			{
				name: "bridge overlaps lanCIDR",
				lease: transport.LeaseTuple{
					BridgeSubnet: netip.MustParsePrefix("192.0.2.0/24"),
					VMNetGateway: netip.MustParseAddr("192.0.2.1"),
					VMIP:         netip.MustParseAddr("192.0.2.5"),
				},
			},
			{
				name: "gateway outside bridgeSubnet",
				lease: transport.LeaseTuple{
					BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
					VMNetGateway: netip.MustParseAddr("192.168.65.1"),
					VMIP:         netip.MustParseAddr("192.168.64.5"),
				},
			},
			{
				name: "vmIP outside bridgeSubnet",
				lease: transport.LeaseTuple{
					BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
					VMNetGateway: netip.MustParseAddr("192.168.64.1"),
					VMIP:         netip.MustParseAddr("192.168.65.5"),
				},
			},
			{
				name: "vmIP equals gateway",
				lease: transport.LeaseTuple{
					BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
					VMNetGateway: netip.MustParseAddr("192.168.64.1"),
					VMIP:         netip.MustParseAddr("192.168.64.1"),
				},
			},
		}

		for _, tc := range badLeases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := RenderAllPolicies(spec, tc.lease)
				require.Error(t, err)
			})
		}

		_, err := RenderAllPolicies(nil, testActiveLease())
		require.Error(t, err)
	})
}

func TestUpstreamDNSConfigAndDigest(t *testing.T) {
	t.Parallel()

	gw := netip.MustParseAddr("192.168.64.1")
	conf := RenderUpstreamDNSConfig(gw)
	assert.Equal(t, "forward . 192.168.64.1:53\n", conf)

	sum := sha256.Sum256([]byte(conf))
	assert.Equal(t, hex.EncodeToString(sum[:]), UpstreamDNSSHA256(gw))

	for _, bad := range []netip.Addr{{}, netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("fe80::1")} {
		assert.Empty(t, RenderUpstreamDNSConfig(bad))
		assert.Empty(t, UpstreamDNSSHA256(bad))
	}
}

type recordedApplier struct {
	calls        []string
	manifests    [][]byte
	caPEMs       [][]byte
	cmNamespaces []string
	cmNames      []string
	cmData       []map[string]string
	annKey       string
	annValue     string
	failAt       string
}

func (a *recordedApplier) ApplyManifest(_ context.Context, caPEM, manifestYAML []byte) error {
	docs := decodeYAMLBasic(manifestYAML)
	name := "unknown"
	if len(docs) > 0 {
		if meta, ok := docs[0]["metadata"].(map[string]any); ok {
			if n, ok := meta["name"].(string); ok {
				name = n
			}
		}
	}
	step := "apply:" + name
	a.calls = append(a.calls, step)
	a.caPEMs = append(a.caPEMs, append([]byte(nil), caPEM...))
	a.manifests = append(a.manifests, append([]byte(nil), manifestYAML...))
	if a.failAt == step {
		return errors.New("injected failure at " + step)
	}
	return nil
}

func (a *recordedApplier) PatchConfigMap(_ context.Context, caPEM []byte, namespace, name string, data map[string]string) error {
	step := "patch-cm:" + namespace + "/" + name
	a.calls = append(a.calls, step)
	a.caPEMs = append(a.caPEMs, append([]byte(nil), caPEM...))
	a.cmNamespaces = append(a.cmNamespaces, namespace)
	a.cmNames = append(a.cmNames, name)
	a.cmData = append(a.cmData, data)
	if a.failAt == step {
		return errors.New("injected failure at " + step)
	}
	return nil
}

func (a *recordedApplier) PatchDeploymentAnnotation(_ context.Context, caPEM []byte, namespace, name, key, value string) error {
	step := "patch-deploy:" + namespace + "/" + name
	a.calls = append(a.calls, step)
	a.caPEMs = append(a.caPEMs, append([]byte(nil), caPEM...))
	a.annKey = key
	a.annValue = value
	if a.failAt == step {
		return errors.New("injected failure at " + step)
	}
	return nil
}

func (a *recordedApplier) WaitDeploymentReady(_ context.Context, caPEM []byte, namespace, name string) error {
	step := "wait-deploy:" + namespace + "/" + name
	a.calls = append(a.calls, step)
	a.caPEMs = append(a.caPEMs, append([]byte(nil), caPEM...))
	if a.failAt == step {
		return errors.New("injected failure at " + step)
	}
	return nil
}

func decodeYAMLBasic(raw []byte) []map[string]any {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []map[string]any
	for {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			break
		}
		if len(m) > 0 {
			docs = append(docs, m)
		}
	}
	return docs
}

type recordedProber struct {
	calls  *[]string
	failAt string
}

func (p *recordedProber) ProbeDNS(_ context.Context) error {
	step := "probe-dns"
	*p.calls = append(*p.calls, step)
	if p.failAt == step {
		return errors.New("injected failure at probe-dns")
	}
	return nil
}

func TestReconcilerReconcileLease(t *testing.T) {
	t.Parallel()

	caPEM := []byte("-----BEGIN CERTIFICATE-----\nMIIBsynthetic\n-----END CERTIFICATE-----\n")

	t.Run("enforces exact non-deadlocking order and never touches berth-allowed-zones", func(t *testing.T) {
		t.Parallel()
		applier := &recordedApplier{}
		prober := &recordedProber{calls: &applier.calls}

		rec, err := NewReconciler(applier, prober, nil)
		require.NoError(t, err)

		// Verify transport.K8sReconciler interface compatibility at runtime too.
		var hook transport.K8sReconciler = rec
		spec := testExposedClusterSpec(t)
		lease := testActiveLease()

		require.NoError(t, hook.ReconcileLease(context.Background(), spec, lease, caPEM))

		wantOrder := []string{
			"apply:berth-deny-external-ingress",
			"apply:berth-coredns-egress",
			"patch-cm:kube-system/berth-upstream-dns",
			"patch-deploy:kube-system/coredns",
			"wait-deploy:kube-system/coredns",
			"probe-dns",
		}
		assert.Equal(t, wantOrder, applier.calls)

		require.Len(t, applier.manifests, 2)
		assertCiliumPolicyInvariants(t, decodeYAMLStream(t, applier.manifests[0]))
		assertCiliumPolicyInvariants(t, decodeYAMLStream(t, applier.manifests[1]))
		assert.Contains(t, string(applier.manifests[0]), "192.168.64.5/32")
		assert.Contains(t, string(applier.manifests[1]), "192.168.64.1/32")

		// Confirm berth-upstream-dns updated and berth-allowed-zones never touched.
		assert.Equal(t, []string{KubeSystemNamespace}, applier.cmNamespaces)
		assert.Equal(t, []string{UpstreamDNSConfigMapName}, applier.cmNames)
		assert.NotContains(t, applier.cmNames, AllowedZonesConfigMapName)
		require.Len(t, applier.cmData, 1)
		assert.Equal(t, map[string]string{
			UpstreamDNSConfigKey: "forward . 192.168.64.1:53\n",
		}, applier.cmData[0])

		assert.Equal(t, UpstreamDNSAnnotationKey, applier.annKey)
		assert.Equal(t, UpstreamDNSSHA256(lease.VMNetGateway), applier.annValue)

		require.Len(t, applier.caPEMs, 5)
		for _, gotCA := range applier.caPEMs {
			assert.Equal(t, caPEM, gotCA)
		}
	})

	t.Run("short-circuits immediately on failure at every step", func(t *testing.T) {
		t.Parallel()
		steps := []string{
			"apply:berth-deny-external-ingress",
			"apply:berth-coredns-egress",
			"patch-cm:kube-system/berth-upstream-dns",
			"patch-deploy:kube-system/coredns",
			"wait-deploy:kube-system/coredns",
			"probe-dns",
		}
		for i, failStep := range steps {
			t.Run(failStep, func(t *testing.T) {
				t.Parallel()
				applier := &recordedApplier{failAt: failStep}
				prober := &recordedProber{calls: &applier.calls, failAt: failStep}
				rec, err := NewReconciler(applier, prober, nil)
				require.NoError(t, err)

				err = rec.ReconcileLease(context.Background(), testClusterSpec(t), testActiveLease(), caPEM)
				require.Error(t, err)
				assert.Contains(t, err.Error(), failStep)
				assert.Equal(t, steps[:i+1], applier.calls)
			})
		}
	})

	t.Run("recovers cleanly on retry after transient step 2 failure and handles lease shift", func(t *testing.T) {
		t.Parallel()
		applier := &recordedApplier{failAt: "patch-cm:kube-system/berth-upstream-dns"}
		prober := &recordedProber{calls: &applier.calls}
		rec, err := NewReconciler(applier, prober, nil)
		require.NoError(t, err)

		spec := testClusterSpec(t)
		lease1 := testActiveLease()

		// Attempt 1 fails at step 2 ConfigMap patch and stops before annotation/rollout/probe.
		err = rec.ReconcileLease(context.Background(), spec, lease1, caPEM)
		require.Error(t, err)
		assert.Equal(t, []string{
			"apply:berth-deny-external-ingress",
			"apply:berth-coredns-egress",
			"patch-cm:kube-system/berth-upstream-dns",
		}, applier.calls)

		// Attempt 2 retries idempotently after clearing transient failure and completes all steps.
		applier.failAt = ""
		applier.calls = nil
		require.NoError(t, rec.ReconcileLease(context.Background(), spec, lease1, caPEM))
		assert.Equal(t, []string{
			"apply:berth-deny-external-ingress",
			"apply:berth-coredns-egress",
			"patch-cm:kube-system/berth-upstream-dns",
			"patch-deploy:kube-system/coredns",
			"wait-deploy:kube-system/coredns",
			"probe-dns",
		}, applier.calls)
		assert.Equal(t, UpstreamDNSSHA256(lease1.VMNetGateway), applier.annValue)

		// Attempt 3 shifts to a new vmnet subnet/gateway and updates upstream digest cleanly.
		lease2 := transport.LeaseTuple{
			BridgeSubnet: netip.MustParsePrefix("192.168.65.0/24"),
			VMNetGateway: netip.MustParseAddr("192.168.65.1"),
			VMIP:         netip.MustParseAddr("192.168.65.9"),
		}
		applier.calls = nil
		require.NoError(t, rec.ReconcileLease(context.Background(), spec, lease2, caPEM))
		assert.Equal(t, UpstreamDNSSHA256(lease2.VMNetGateway), applier.annValue)
		assert.NotEqual(t, UpstreamDNSSHA256(lease1.VMNetGateway), applier.annValue)
	})

	t.Run("constructor and input validation negatives", func(t *testing.T) {
		t.Parallel()
		applier := &recordedApplier{}
		prober := &recordedProber{calls: &applier.calls}

		_, err := NewReconciler(nil, prober, nil)
		require.Error(t, err)
		_, err = NewReconciler(applier, nil, nil)
		require.Error(t, err)

		var nilRec *Reconciler
		require.Error(t, nilRec.ReconcileLease(context.Background(), testClusterSpec(t), testActiveLease(), caPEM))

		rec, err := NewReconciler(applier, prober, slog.New(slog.NewTextHandler(io.Discard, nil)))
		require.NoError(t, err)

		// Verify fallback logger when a Reconciler struct has nil logger.
		bareRec := &Reconciler{applier: applier, dnsProber: prober}
		assert.NotNil(t, bareRec.log())

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		require.Error(t, rec.ReconcileLease(canceledCtx, testClusterSpec(t), testActiveLease(), caPEM))
		require.Error(t, rec.ReconcileLease(context.Background(), nil, testActiveLease(), caPEM))
		badSpec := testClusterSpec(t)
		badSpec.Kubernetes.PodCIDR = "bad"
		require.Error(t, rec.ReconcileLease(context.Background(), badSpec, testActiveLease(), caPEM))
		require.Error(t, rec.ReconcileLease(context.Background(), testClusterSpec(t), transport.LeaseTuple{}, caPEM))
		require.Error(t, rec.ReconcileLease(context.Background(), testClusterSpec(t), testActiveLease(), nil))
		require.Error(t, rec.ReconcileLease(context.Background(), testClusterSpec(t), testActiveLease(), []byte("   \n\t")))
		assert.Empty(t, applier.calls)
	})
}

type fakeCmdRunner struct {
	gotSpecs []transport.CmdSpec
	err      error
}

func (f *fakeCmdRunner) Run(_ context.Context, spec transport.CmdSpec) (transport.CmdResult, error) {
	f.gotSpecs = append(f.gotSpecs, spec)
	if f.err != nil {
		return transport.CmdResult{}, f.err
	}
	return transport.CmdResult{}, nil
}

func TestSSHDNSProber(t *testing.T) {
	t.Parallel()

	t.Run("invokes exact zero-argument berth-maint dns-probe via hardened SSH", func(t *testing.T) {
		t.Parallel()
		runner := &fakeCmdRunner{}
		sshClient, err := transport.NewSSHClient(
			transport.DefaultPaths(),
			netip.MustParseAddr("10.99.0.1"),
			runner,
		)
		require.NoError(t, err)

		prober, err := NewSSHDNSProber(sshClient)
		require.NoError(t, err)
		require.NoError(t, prober.ProbeDNS(context.Background()))

		require.Len(t, runner.gotSpecs, 1)
		got := runner.gotSpecs[0]
		assert.Equal(t, transport.DefaultSSHBin, got.Name)
		joined := strings.Join(got.Args, " ")
		assert.Contains(t, joined, "BatchMode=yes")
		assert.Contains(t, joined, "StrictHostKeyChecking=yes")
		assert.True(t, strings.HasSuffix(joined, "-- sudo -n /usr/local/libexec/berth-maint dns-probe"), "got args: %s", joined)
	})

	t.Run("propagates error and rejects nil client", func(t *testing.T) {
		t.Parallel()
		_, err := NewSSHDNSProber(nil)
		require.Error(t, err)

		var nilProber *SSHDNSProber
		require.Error(t, nilProber.ProbeDNS(context.Background()))

		runner := &fakeCmdRunner{err: errors.New("dns-probe exit 1")}
		sshClient, err := transport.NewSSHClient(
			transport.DefaultPaths(),
			netip.MustParseAddr("10.99.0.1"),
			runner,
		)
		require.NoError(t, err)

		prober, err := NewSSHDNSProber(sshClient)
		require.NoError(t, err)
		err = prober.ProbeDNS(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "dns-probe")
	})
}
