package cni

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/transport"
)

const (
	ciliumV2APIVersion  = "cilium.io/v2"
	k8sNetPolAPIVersion = "networking.k8s.io/v1"

	kindCiliumLBIPPool = "CiliumLoadBalancerIPPool"
	kindCiliumCCNP     = "CiliumClusterwideNetworkPolicy"
	kindCiliumCNP      = "CiliumNetworkPolicy"
	kindK8sNetPol      = "NetworkPolicy"

	// DefaultNamespace is the built-in Kubernetes default namespace.
	DefaultNamespace = "default"
	// KubeSystemNamespace is the Kubernetes system namespace hosting CoreDNS, Cilium, and local-path-provisioner.
	KubeSystemNamespace = "kube-system"
	// BerthSystemNamespace is the namespace for berth platform resources.
	BerthSystemNamespace = "berth-system"
	// LocalPathNamespace is the namespace hosting local-path-provisioner (consolidated into kube-system).
	LocalPathNamespace = KubeSystemNamespace

	// ExposureServiceLabelKey is the label selecting LoadBalancer Services for berth LB-IPAM.
	ExposureServiceLabelKey = "berth.io/exposure"
	// ExposureServiceLabelVal is the required label value for berth LB-IPAM Service selection.
	ExposureServiceLabelVal = "true"

	// LBIPPoolName is the name of the clusterwide CiliumLoadBalancerIPPool.
	LBIPPoolName = "berth-vip-pool"
	// DenyExternalIngressCCNPName is the name of the external-ingress deny CCNP.
	DenyExternalIngressCCNPName = "berth-deny-external-ingress"
	// DenyInternalEgressCCNPName is the name of the internal-egress deny CCNP.
	DenyInternalEgressCCNPName = "berth-deny-internal-egress"
	// DefaultDenyEgressNetPolName is the name of the per-namespace default-deny egress NetworkPolicy.
	DefaultDenyEgressNetPolName = "berth-default-deny-egress"
	// CoreDNSEgressCNPName is the name of CoreDNS's egress CiliumNetworkPolicy.
	CoreDNSEgressCNPName = "berth-coredns-egress"
	// LocalPathEgressCNPName is the name of local-path-provisioner's egress CiliumNetworkPolicy.
	LocalPathEgressCNPName = "berth-local-path-egress"

	ciliumK8sLabelPrefix      = "k8s:"
	ciliumNamespaceLabel      = "k8s:io.kubernetes.pod.namespace"
	ciliumServiceAccountLabel = "k8s:io.cilium.k8s.policy.serviceaccount"
	k8sServiceAccountLabel    = "io.cilium.k8s.policy.serviceaccount"

	coreDNSServiceAccount   = "coredns"
	localPathServiceAccount = "local-path-provisioner-service-account"
)

var internalEgressStaticParents = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
}

type objectMeta struct {
	Name      string            `yaml:"name"`
	Namespace string            `yaml:"namespace,omitempty"`
	Labels    map[string]string `yaml:"labels,omitempty"`
}

type labelSelectorRequirement struct {
	Key      string   `yaml:"key"`
	Operator string   `yaml:"operator"`
	Values   []string `yaml:"values,omitempty"`
}

type labelSelector struct {
	MatchLabels      map[string]string          `yaml:"matchLabels,omitempty"`
	MatchExpressions []labelSelectorRequirement `yaml:"matchExpressions,omitempty"`
}

type ciliumLBIPPoolManifest struct {
	APIVersion string             `yaml:"apiVersion"`
	Kind       string             `yaml:"kind"`
	Metadata   objectMeta         `yaml:"metadata"`
	Spec       ciliumLBIPPoolSpec `yaml:"spec"`
}

type ciliumLBIPPoolSpec struct {
	Blocks          []ciliumIPBlock `yaml:"blocks"`
	ServiceSelector labelSelector   `yaml:"serviceSelector"`
}

type ciliumIPBlock struct {
	CIDR string `yaml:"cidr"`
}

type ciliumCCNPManifest struct {
	APIVersion string           `yaml:"apiVersion"`
	Kind       string           `yaml:"kind"`
	Metadata   objectMeta       `yaml:"metadata"`
	Specs      []ciliumRuleSpec `yaml:"specs"`
}

type ciliumCNPManifest struct {
	APIVersion string         `yaml:"apiVersion"`
	Kind       string         `yaml:"kind"`
	Metadata   objectMeta     `yaml:"metadata"`
	Spec       ciliumRuleSpec `yaml:"spec"`
}

type ciliumRuleSpec struct {
	EndpointSelector  labelSelector         `yaml:"endpointSelector"`
	EnableDefaultDeny *ciliumDefaultDenyCfg `yaml:"enableDefaultDeny,omitempty"`
	Ingress           []ciliumIngressRule   `yaml:"ingress,omitempty"`
	IngressDeny       []ciliumIngressDeny   `yaml:"ingressDeny,omitempty"`
	Egress            []ciliumEgressRule    `yaml:"egress,omitempty"`
	EgressDeny        []ciliumEgressDeny    `yaml:"egressDeny,omitempty"`
}

type ciliumDefaultDenyCfg struct {
	Ingress *bool `yaml:"ingress,omitempty"`
	Egress  *bool `yaml:"egress,omitempty"`
}

type cidrRule struct {
	CIDR   string   `yaml:"cidr"`
	Except []string `yaml:"except,omitempty"`
}

type ciliumPortProtocol struct {
	Port     string `yaml:"port"`
	Protocol string `yaml:"protocol"`
}

type ciliumDNSRule struct {
	MatchPattern string `yaml:"matchPattern,omitempty"`
}

type ciliumL7Rules struct {
	DNS []ciliumDNSRule `yaml:"dns,omitempty"`
}

type ciliumPortRule struct {
	Ports []ciliumPortProtocol `yaml:"ports"`
	Rules *ciliumL7Rules       `yaml:"rules,omitempty"`
}

type ciliumPortDenyRule struct {
	Ports []ciliumPortProtocol `yaml:"ports"`
}

type ciliumIngressRule struct {
	FromCIDRSet []cidrRule       `yaml:"fromCIDRSet,omitempty"`
	ToPorts     []ciliumPortRule `yaml:"toPorts,omitempty"`
}

type ciliumIngressDeny struct {
	FromCIDRSet  []cidrRule `yaml:"fromCIDRSet,omitempty"`
	FromEntities []string   `yaml:"fromEntities,omitempty"`
}

type ciliumEgressRule struct {
	ToEndpoints []labelSelector  `yaml:"toEndpoints,omitempty"`
	ToEntities  []string         `yaml:"toEntities,omitempty"`
	ToCIDRSet   []cidrRule       `yaml:"toCIDRSet,omitempty"`
	ToPorts     []ciliumPortRule `yaml:"toPorts,omitempty"`
}

type ciliumEgressDeny struct {
	ToCIDRSet  []cidrRule           `yaml:"toCIDRSet,omitempty"`
	ToEntities []string             `yaml:"toEntities,omitempty"`
	ToPorts    []ciliumPortDenyRule `yaml:"toPorts,omitempty"`
}

type k8sDefaultDenyEgressSpec struct {
	PodSelector labelSelector `yaml:"podSelector"`
	PolicyTypes []string      `yaml:"policyTypes"`
	Egress      []any         `yaml:"egress"`
}

type k8sDefaultDenyEgressManifest struct {
	APIVersion string                   `yaml:"apiVersion"`
	Kind       string                   `yaml:"kind"`
	Metadata   objectMeta               `yaml:"metadata"`
	Spec       k8sDefaultDenyEgressSpec `yaml:"spec"`
}

type k8sDefaultDenyIngressSpec struct {
	PodSelector labelSelector `yaml:"podSelector"`
	PolicyTypes []string      `yaml:"policyTypes"`
	Ingress     []any         `yaml:"ingress"`
}

type k8sDefaultDenyIngressManifest struct {
	APIVersion string                    `yaml:"apiVersion"`
	Kind       string                    `yaml:"kind"`
	Metadata   objectMeta                `yaml:"metadata"`
	Spec       k8sDefaultDenyIngressSpec `yaml:"spec"`
}

// RenderLBIPPool renders the clusterwide CiliumLoadBalancerIPPool (cilium.io/v2)
// scoped to Services carrying berth.io/exposure: "true".
func RenderLBIPPool(spec *config.ClusterSpec) ([]byte, error) {
	if err := validateSpec(spec); err != nil {
		return nil, err
	}
	doc := ciliumLBIPPoolManifest{
		APIVersion: ciliumV2APIVersion,
		Kind:       kindCiliumLBIPPool,
		Metadata:   managedMeta(LBIPPoolName, ""),
		Spec: ciliumLBIPPoolSpec{
			Blocks: []ciliumIPBlock{
				{CIDR: spec.Network.VIPPoolCIDR},
			},
			ServiceSelector: labelSelector{
				MatchLabels: map[string]string{
					ExposureServiceLabelKey: ExposureServiceLabelVal,
				},
			},
		},
	}
	return encodeYAMLDocument(doc)
}

// RenderDenyExternalIngressCCNP renders the namespace- and selector-partitioned
// berth-deny-external-ingress CiliumClusterwideNetworkPolicy with separate
// fromCIDRSet and fromEntities deny rules and strictly parent-contained excepts.
// When lease is non-empty, it must satisfy validateActiveLease.
func RenderDenyExternalIngressCCNP(spec *config.ClusterSpec, lease transport.LeaseTuple) ([]byte, error) {
	if err := validateSpec(spec); err != nil {
		return nil, err
	}
	guestVPNIP, err := spec.GuestVPNIP()
	if err != nil {
		return nil, fmt.Errorf("resolve guest VPN IP: %w", err)
	}
	vpnPrefix := netip.MustParsePrefix(spec.Network.VPNCIDR).Masked()
	lanPrefix := netip.MustParsePrefix(spec.Network.LANCIDR).Masked()

	parents := []netip.Prefix{vpnPrefix}
	excepts := []netip.Prefix{netip.PrefixFrom(guestVPNIP, 32)}

	if lease != (transport.LeaseTuple{}) {
		if err := validateActiveLease(spec, lease); err != nil {
			return nil, err
		}
		parents = append(parents, lease.BridgeSubnet.Masked())
		excepts = append(excepts, netip.PrefixFrom(lease.VMIP, 32))
	}
	parents = append(parents, lanPrefix)

	denyRules := []ciliumIngressDeny{
		{FromCIDRSet: buildParentContainedCIDRSet(parents, excepts)},
		{FromEntities: []string{"world"}},
	}

	doc := ciliumCCNPManifest{
		APIVersion: ciliumV2APIVersion,
		Kind:       kindCiliumCCNP,
		Metadata:   managedMeta(DenyExternalIngressCCNPName, ""),
		Specs:      buildExternalIngressSpecs(spec.Network.ExposedServices, denyRules),
	}
	return encodeYAMLDocument(doc)
}

func buildExternalIngressSpecs(exposed []config.ExposedServiceSpec, denyRules []ciliumIngressDeny) []ciliumRuleSpec {
	disableIngress := false
	defaultDeny := &ciliumDefaultDenyCfg{Ingress: &disableIngress}

	if len(exposed) == 0 {
		return []ciliumRuleSpec{
			{
				EndpointSelector: labelSelector{
					MatchExpressions: []labelSelectorRequirement{
						{Key: ciliumNamespaceLabel, Operator: "Exists"},
					},
				},
				EnableDefaultDeny: defaultDeny,
				IngressDeny:       denyRules,
			},
		}
	}

	byNS := make(map[string][]config.ExposedServiceSpec)
	for _, svc := range exposed {
		byNS[svc.BackendNamespace] = append(byNS[svc.BackendNamespace], svc)
	}

	exposedNamespaces := make([]string, 0, len(byNS))
	for ns := range byNS {
		exposedNamespaces = append(exposedNamespaces, ns)
	}
	slices.Sort(exposedNamespaces)

	specs := []ciliumRuleSpec{
		{
			EndpointSelector: labelSelector{
				MatchExpressions: []labelSelectorRequirement{
					{Key: ciliumNamespaceLabel, Operator: "Exists"},
					{Key: ciliumNamespaceLabel, Operator: "NotIn", Values: exposedNamespaces},
				},
			},
			EnableDefaultDeny: defaultDeny,
			IngressDeny:       denyRules,
		},
	}

	for _, ns := range exposedNamespaces {
		specs = append(specs, buildNamespaceExternalIngressSpecs(ns, byNS[ns], defaultDeny, denyRules)...)
	}
	return specs
}

func buildNamespaceExternalIngressSpecs(
	ns string,
	svcs []config.ExposedServiceSpec,
	defaultDeny *ciliumDefaultDenyCfg,
	denyRules []ciliumIngressDeny,
) []ciliumRuleSpec {
	bySA := make(map[string][]config.ExposedServiceSpec)
	for _, svc := range svcs {
		bySA[svc.BackendServiceAccount] = append(bySA[svc.BackendServiceAccount], svc)
	}

	exposedSAs := make([]string, 0, len(bySA))
	for sa := range bySA {
		exposedSAs = append(exposedSAs, sa)
	}
	slices.Sort(exposedSAs)

	// Deny every pod in ns whose ServiceAccount is not an exposed ServiceAccount.
	specs := []ciliumRuleSpec{
		{
			EndpointSelector: labelSelector{
				MatchLabels: map[string]string{ciliumNamespaceLabel: ns},
				MatchExpressions: []labelSelectorRequirement{
					{Key: ciliumServiceAccountLabel, Operator: "NotIn", Values: exposedSAs},
				},
			},
			EnableDefaultDeny: defaultDeny,
			IngressDeny:       denyRules,
		},
	}

	// Deny sibling pods sharing an exposed ServiceAccount whose labels do not match
	// any exposed service selector declared for (ns, sa).
	for _, sa := range exposedSAs {
		for _, exprs := range buildSiblingDenyClauses(bySA[sa]) {
			specs = append(specs, ciliumRuleSpec{
				EndpointSelector: labelSelector{
					MatchLabels: map[string]string{
						ciliumNamespaceLabel:      ns,
						ciliumServiceAccountLabel: sa,
					},
					MatchExpressions: exprs,
				},
				EnableDefaultDeny: defaultDeny,
				IngressDeny:       denyRules,
			})
		}
	}
	return specs
}

type selectorKV struct {
	key string
	val string
}

// buildSiblingDenyClauses computes the exact De Morgan complement of the union of
// exposed service selectors sharing a (namespace, serviceAccount) pair so only pods
// matching both SA and a full service selector are exempt from external ingress deny.
func buildSiblingDenyClauses(svcs []config.ExposedServiceSpec) [][]labelSelectorRequirement {
	sortedSvcs := slices.Clone(svcs)
	slices.SortFunc(sortedSvcs, func(a, b config.ExposedServiceSpec) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})

	clauses := []map[string][]string{{}}
	for _, svc := range sortedSvcs {
		kvs := sortedSelectorKVs(svc.Selector)
		if len(kvs) == 0 {
			// A service with no non-SA selector matches every pod under this SA.
			return nil
		}
		next := make([]map[string][]string, 0, len(clauses)*len(kvs))
		for _, clause := range clauses {
			for _, kv := range kvs {
				next = append(next, addNotInValue(clause, kv.key, kv.val))
			}
		}
		clauses = pruneSubsumedClauses(next)
	}

	result := make([][]labelSelectorRequirement, 0, len(clauses))
	for _, clause := range clauses {
		keys := make([]string, 0, len(clause))
		for k := range clause {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		exprs := make([]labelSelectorRequirement, 0, len(keys))
		for _, k := range keys {
			exprs = append(exprs, labelSelectorRequirement{
				Key:      ciliumK8sLabelPrefix + k,
				Operator: "NotIn",
				Values:   clause[k],
			})
		}
		result = append(result, exprs)
	}
	return result
}

func sortedSelectorKVs(sel map[string]string) []selectorKV {
	keys := make([]string, 0, len(sel))
	for k := range sel {
		if k == k8sServiceAccountLabel || k == ciliumServiceAccountLabel {
			continue
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]selectorKV, 0, len(keys))
	for _, k := range keys {
		out = append(out, selectorKV{key: k, val: sel[k]})
	}
	return out
}

func addNotInValue(base map[string][]string, key, val string) map[string][]string {
	cloned := make(map[string][]string, len(base)+1)
	for k, vals := range base {
		cloned[k] = slices.Clone(vals)
	}
	updated := appendUniqueString(cloned[key], val)
	slices.Sort(updated)
	cloned[key] = updated
	return cloned
}

// pruneSubsumedClauses drops duplicate and strictly redundant conjunctions of NotIn
// predicates (clause A subsumes B when every key in A appears in B with A[k] subset B[k]).
func pruneSubsumedClauses(clauses []map[string][]string) []map[string][]string {
	kept := make([]map[string][]string, 0, len(clauses))
	for i, cand := range clauses {
		redundant := false
		for j, other := range clauses {
			if i == j {
				continue
			}
			if clauseSubsumes(other, cand) {
				if !clauseSubsumes(cand, other) || j < i {
					redundant = true
					break
				}
			}
		}
		if !redundant {
			kept = append(kept, cand)
		}
	}
	return kept
}

func clauseSubsumes(broader, narrower map[string][]string) bool {
	if len(broader) > len(narrower) {
		return false
	}
	for k, bVals := range broader {
		nVals, ok := narrower[k]
		if !ok || len(bVals) > len(nVals) {
			return false
		}
		for _, v := range bVals {
			if !slices.Contains(nVals, v) {
				return false
			}
		}
	}
	return true
}

// RenderDenyInternalEgressCCNP renders the 2-spec ServiceAccount-keyed
// berth-deny-internal-egress CiliumClusterwideNetworkPolicy excluding only
// kube-system CoreDNS from internal/LAN/host-management egress denies.
func RenderDenyInternalEgressCCNP(spec *config.ClusterSpec) ([]byte, error) {
	if err := validateSpec(spec); err != nil {
		return nil, err
	}
	guestVPNIP, err := spec.GuestVPNIP()
	if err != nil {
		return nil, fmt.Errorf("resolve guest VPN IP: %w", err)
	}

	denyRules := buildInternalEgressDenyRules(spec, guestVPNIP)
	disableEgress := false
	defaultDeny := &ciliumDefaultDenyCfg{Egress: &disableEgress}

	doc := ciliumCCNPManifest{
		APIVersion: ciliumV2APIVersion,
		Kind:       kindCiliumCCNP,
		Metadata:   managedMeta(DenyInternalEgressCCNPName, ""),
		Specs: []ciliumRuleSpec{
			{
				EndpointSelector: labelSelector{
					MatchExpressions: []labelSelectorRequirement{
						{Key: ciliumNamespaceLabel, Operator: "Exists"},
						{Key: ciliumNamespaceLabel, Operator: "NotIn", Values: []string{KubeSystemNamespace}},
					},
				},
				EnableDefaultDeny: defaultDeny,
				EgressDeny:        denyRules,
			},
			{
				EndpointSelector: labelSelector{
					MatchLabels: map[string]string{ciliumNamespaceLabel: KubeSystemNamespace},
					MatchExpressions: []labelSelectorRequirement{
						{Key: ciliumServiceAccountLabel, Operator: "NotIn", Values: []string{coreDNSServiceAccount}},
					},
				},
				EnableDefaultDeny: defaultDeny,
				EgressDeny:        denyRules,
			},
		},
	}
	return encodeYAMLDocument(doc)
}

func buildInternalEgressDenyRules(spec *config.ClusterSpec, guestVPNIP netip.Addr) []ciliumEgressDeny {
	parents := make([]netip.Prefix, 0, len(internalEgressStaticParents)+1)
	parents = append(parents, internalEgressStaticParents...)
	parents = append(parents, netip.MustParsePrefix(spec.Network.LANCIDR).Masked())

	excepts := []netip.Prefix{
		netip.MustParsePrefix(spec.Kubernetes.PodCIDR).Masked(),
		netip.MustParsePrefix(spec.Kubernetes.ServiceCIDR).Masked(),
		netip.MustParsePrefix(spec.Network.VIPPoolCIDR).Masked(),
		netip.PrefixFrom(guestVPNIP, 32),
	}

	return []ciliumEgressDeny{
		{ToCIDRSet: buildParentContainedCIDRSet(parents, excepts)},
		{
			ToEntities: []string{"host", "remote-node"},
			ToPorts: []ciliumPortDenyRule{
				{
					Ports: []ciliumPortProtocol{
						{Port: "22", Protocol: "TCP"},
						{Port: "10250", Protocol: "TCP"},
					},
				},
			},
		},
	}
}

// RenderDefaultDenyEgressNetPols renders native Kubernetes default-deny egress
// NetworkPolicies (egress: []) across every managed namespace including kube-system.
func RenderDefaultDenyEgressNetPols(spec *config.ClusterSpec) ([]byte, error) {
	if err := validateSpec(spec); err != nil {
		return nil, err
	}
	namespaces := managedNamespaces(spec)
	docs := make([][]byte, 0, len(namespaces))
	for _, ns := range namespaces {
		manifest := k8sDefaultDenyEgressManifest{
			APIVersion: k8sNetPolAPIVersion,
			Kind:       kindK8sNetPol,
			Metadata:   managedMeta(DefaultDenyEgressNetPolName, ns),
			Spec: k8sDefaultDenyEgressSpec{
				PodSelector: labelSelector{},
				PolicyTypes: []string{"Egress"},
				Egress:      []any{},
			},
		}
		b, err := encodeYAMLDocument(manifest)
		if err != nil {
			return nil, fmt.Errorf("encode default-deny egress policy for %s: %w", ns, err)
		}
		docs = append(docs, b)
	}
	return joinYAMLDocuments(docs), nil
}

// RenderCoreDNSEgressCNP renders the kube-system CiliumNetworkPolicy granting
// CoreDNS (SA coredns) egress strictly to kube-apiserver:6443 and vmnetGW/32:53.
func RenderCoreDNSEgressCNP(vmnetGW netip.Addr) ([]byte, error) {
	if !vmnetGW.IsValid() || !vmnetGW.Is4() || vmnetGW.IsUnspecified() {
		return nil, fmt.Errorf("vmnet gateway %q must be a valid non-unspecified IPv4 address", vmnetGW)
	}
	return renderCoreDNSEgressCNP(vmnetGW)
}

func renderCoreDNSEgressCNP(vmnetGW netip.Addr) ([]byte, error) {
	egressRules := []ciliumEgressRule{
		{
			ToEntities: []string{"kube-apiserver"},
			ToPorts: []ciliumPortRule{
				{Ports: []ciliumPortProtocol{{Port: ciliumK8sServicePort, Protocol: "TCP"}}},
			},
		},
	}
	if vmnetGW.IsValid() && vmnetGW.Is4() && !vmnetGW.IsUnspecified() {
		egressRules = append(egressRules, ciliumEgressRule{
			ToCIDRSet: []cidrRule{{CIDR: netip.PrefixFrom(vmnetGW, 32).String()}},
			ToPorts: []ciliumPortRule{
				{Ports: []ciliumPortProtocol{{Port: "53", Protocol: "UDP"}, {Port: "53", Protocol: "TCP"}}},
			},
		})
	}
	doc := ciliumCNPManifest{
		APIVersion: ciliumV2APIVersion,
		Kind:       kindCiliumCNP,
		Metadata:   managedMeta(CoreDNSEgressCNPName, KubeSystemNamespace),
		Spec: ciliumRuleSpec{
			EndpointSelector: labelSelector{
				MatchLabels: map[string]string{k8sServiceAccountLabel: coreDNSServiceAccount},
			},
			Egress: egressRules,
		},
	}
	return encodeYAMLDocument(doc)
}

// RenderLocalPathEgressCNP renders the kube-system CiliumNetworkPolicy granting
// local-path-provisioner egress strictly to kube-apiserver:6443 and internal
// cluster DNS via kube-system CoreDNS.
func RenderLocalPathEgressCNP(spec *config.ClusterSpec) ([]byte, error) {
	if err := validateSpec(spec); err != nil {
		return nil, err
	}
	doc := ciliumCNPManifest{
		APIVersion: ciliumV2APIVersion,
		Kind:       kindCiliumCNP,
		Metadata:   managedMeta(LocalPathEgressCNPName, LocalPathNamespace),
		Spec: ciliumRuleSpec{
			EndpointSelector: labelSelector{
				MatchLabels: map[string]string{k8sServiceAccountLabel: localPathServiceAccount},
			},
			Egress: []ciliumEgressRule{
				{
					ToEntities: []string{"kube-apiserver"},
					ToPorts: []ciliumPortRule{
						{Ports: []ciliumPortProtocol{{Port: ciliumK8sServicePort, Protocol: "TCP"}}},
					},
				},
				{
					ToEndpoints: []labelSelector{{
						MatchLabels: map[string]string{
							ciliumNamespaceLabel:      KubeSystemNamespace,
							ciliumServiceAccountLabel: coreDNSServiceAccount,
						},
					}},
					ToPorts: []ciliumPortRule{{
						Ports: []ciliumPortProtocol{{Port: "53", Protocol: "UDP"}, {Port: "53", Protocol: "TCP"}},
						Rules: &ciliumL7Rules{
							DNS: []ciliumDNSRule{
								{MatchPattern: "**.cluster.local"},
								{MatchPattern: "**." + spec.PKI.PrivateDomain},
							},
						},
					}},
				},
			},
		},
	}
	return encodeYAMLDocument(doc)
}

// RenderExposedServicePolicies renders the per-ExposedService Pod-scoped native
// default-deny ingress NetworkPolicy paired with its ServiceAccount-bound Cilium
// allowlist CNP on exact target ports and allowed peer CIDRs.
func RenderExposedServicePolicies(spec *config.ClusterSpec) ([]byte, error) {
	if err := validateSpec(spec); err != nil {
		return nil, err
	}
	if len(spec.Network.ExposedServices) == 0 {
		return nil, nil
	}

	sortedSvcs := slices.Clone(spec.Network.ExposedServices)
	slices.SortFunc(sortedSvcs, func(a, b config.ExposedServiceSpec) int {
		return cmp.Or(
			cmp.Compare(a.BackendNamespace, b.BackendNamespace),
			cmp.Compare(a.Name, b.Name),
		)
	})

	docs := make([][]byte, 0, len(sortedSvcs)*2)
	for i := range sortedSvcs {
		svc := &sortedSvcs[i]
		denyDoc, allowDoc, err := renderExposedServicePair(svc)
		if err != nil {
			return nil, fmt.Errorf("exposed service %q: %w", svc.Name, err)
		}
		docs = append(docs, denyDoc, allowDoc)
	}
	return joinYAMLDocuments(docs), nil
}

func renderExposedServicePair(svc *config.ExposedServiceSpec) (denyYAML, allowYAML []byte, err error) {
	podLabels := make(map[string]string, len(svc.Selector))
	maps.Copy(podLabels, svc.Selector)

	denyManifest := k8sDefaultDenyIngressManifest{
		APIVersion: k8sNetPolAPIVersion,
		Kind:       kindK8sNetPol,
		Metadata:   managedMeta("berth-deny-ingress-"+svc.Name, svc.BackendNamespace),
		Spec: k8sDefaultDenyIngressSpec{
			PodSelector: labelSelector{MatchLabels: podLabels},
			PolicyTypes: []string{"Ingress"},
			Ingress:     []any{},
		},
	}
	denyYAML, err = encodeYAMLDocument(denyManifest)
	if err != nil {
		return nil, nil, err
	}

	allowLabels := make(map[string]string, len(svc.Selector)+1)
	maps.Copy(allowLabels, svc.Selector)
	allowLabels[k8sServiceAccountLabel] = svc.BackendServiceAccount

	cidrSet, err := buildAllowedPeerCIDRSet(svc.AllowedPeerCIDRs)
	if err != nil {
		return nil, nil, err
	}
	allowManifest := ciliumCNPManifest{
		APIVersion: ciliumV2APIVersion,
		Kind:       kindCiliumCNP,
		Metadata:   managedMeta("berth-allow-ingress-"+svc.Name, svc.BackendNamespace),
		Spec: ciliumRuleSpec{
			EndpointSelector: labelSelector{MatchLabels: allowLabels},
			Ingress: []ciliumIngressRule{{
				FromCIDRSet: cidrSet,
				ToPorts:     []ciliumPortRule{{Ports: buildTargetPorts(svc.Ports)}},
			}},
		},
	}
	allowYAML, err = encodeYAMLDocument(allowManifest)
	if err != nil {
		return nil, nil, err
	}
	return denyYAML, allowYAML, nil
}

// RenderAllPolicies renders the complete multi-document YAML bundle of berth
// LB-IPAM, Cilium policies, and native Kubernetes NetworkPolicies. When lease is
// empty (pre-lease), bridgeSubnet is omitted from external ingress deny and
// CoreDNS egress permits kube-apiserver only; partially populated or invalid
// leases are rejected.
func RenderAllPolicies(spec *config.ClusterSpec, lease transport.LeaseTuple) ([]byte, error) {
	if err := validateSpec(spec); err != nil {
		return nil, err
	}
	coreDNSFn := func() ([]byte, error) {
		return renderCoreDNSEgressCNP(netip.Addr{})
	}
	if lease != (transport.LeaseTuple{}) {
		if err := validateActiveLease(spec, lease); err != nil {
			return nil, err
		}
		coreDNSFn = func() ([]byte, error) {
			return RenderCoreDNSEgressCNP(lease.VMNetGateway)
		}
	}

	// Emit system allow policies ahead of default-deny, and exposed-service
	// ingress deny+allow pairs ahead of clusterwide deny rules so sequential
	// document application never disrupts CoreDNS or leaves exposed pods
	// momentarily unprotected if a later apply fails.
	steps := []struct {
		name string
		fn   func() ([]byte, error)
	}{
		{name: "LB IP pool", fn: func() ([]byte, error) { return RenderLBIPPool(spec) }},
		{name: "CoreDNS egress CNP", fn: coreDNSFn},
		{name: "local-path egress CNP", fn: func() ([]byte, error) { return RenderLocalPathEgressCNP(spec) }},
		{name: "default-deny egress policies", fn: func() ([]byte, error) { return RenderDefaultDenyEgressNetPols(spec) }},
		{name: "exposed-service policies", fn: func() ([]byte, error) { return RenderExposedServicePolicies(spec) }},
		{name: "deny-external-ingress CCNP", fn: func() ([]byte, error) { return RenderDenyExternalIngressCCNP(spec, lease) }},
		{name: "deny-internal-egress CCNP", fn: func() ([]byte, error) { return RenderDenyInternalEgressCCNP(spec) }},
	}

	docs := make([][]byte, 0, len(steps))
	for _, step := range steps {
		doc, err := step.fn()
		if err != nil {
			return nil, fmt.Errorf("render %s: %w", step.name, err)
		}
		if len(doc) > 0 {
			docs = append(docs, doc)
		}
	}
	return joinYAMLDocuments(docs), nil
}

// buildParentContainedCIDRSet constructs Cilium CIDRRule entries while enforcing
// Cilium rule_validation.go:635-690: every except prefix is attached strictly
// to parent prefixes that strictly contain it, duplicate parents/excepts are
// removed, and any parent wholly covered by an except is omitted.
func buildParentContainedCIDRSet(parents, excepts []netip.Prefix) []cidrRule {
	seenParents := make(map[netip.Prefix]struct{}, len(parents))
	rules := make([]cidrRule, 0, len(parents))

	for _, rawParent := range parents {
		if !rawParent.IsValid() || !rawParent.Addr().Is4() {
			continue
		}
		parent := rawParent.Masked()
		if _, dup := seenParents[parent]; dup {
			continue
		}
		seenParents[parent] = struct{}{}

		exempted, parentExcepts := collectParentExcepts(parent, excepts)
		if exempted {
			continue
		}
		rules = append(rules, cidrRule{
			CIDR:   parent.String(),
			Except: parentExcepts,
		})
	}
	return rules
}

func collectParentExcepts(parent netip.Prefix, excepts []netip.Prefix) (exempted bool, out []string) {
	seen := make(map[netip.Prefix]struct{}, len(excepts))
	matched := make([]netip.Prefix, 0)
	for _, rawExcept := range excepts {
		if !rawExcept.IsValid() || !rawExcept.Addr().Is4() {
			continue
		}
		except := rawExcept.Masked()
		if prefixCovers(except, parent) {
			return true, nil
		}
		if !strictlyContains(parent, except) {
			continue
		}
		if _, dup := seen[except]; dup {
			continue
		}
		seen[except] = struct{}{}
		matched = append(matched, except)
	}
	slices.SortFunc(matched, comparePrefixes)
	out = make([]string, 0, len(matched))
	for _, ex := range matched {
		out = append(out, ex.String())
	}
	return false, out
}

func strictlyContains(parent, child netip.Prefix) bool {
	p := parent.Masked()
	c := child.Masked()
	return p.IsValid() && c.IsValid() &&
		p.Addr().Is4() && c.Addr().Is4() &&
		c.Bits() > p.Bits() &&
		p.Contains(c.Addr())
}

func prefixCovers(outer, inner netip.Prefix) bool {
	o := outer.Masked()
	i := inner.Masked()
	return o.IsValid() && i.IsValid() &&
		o.Addr().Is4() && i.Addr().Is4() &&
		i.Bits() >= o.Bits() &&
		o.Contains(i.Addr())
}

func comparePrefixes(a, b netip.Prefix) int {
	if cmp := a.Addr().Compare(b.Addr()); cmp != 0 {
		return cmp
	}
	if a.Bits() < b.Bits() {
		return -1
	}
	if a.Bits() > b.Bits() {
		return 1
	}
	return 0
}

func buildAllowedPeerCIDRSet(rawCIDRs []string) ([]cidrRule, error) {
	prefixes := make([]netip.Prefix, 0, len(rawCIDRs))
	seen := make(map[netip.Prefix]struct{}, len(rawCIDRs))
	for _, raw := range rawCIDRs {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("invalid allowed peer CIDR %q", raw)
		}
		masked := p.Masked()
		if _, dup := seen[masked]; dup {
			continue
		}
		seen[masked] = struct{}{}
		prefixes = append(prefixes, masked)
	}
	slices.SortFunc(prefixes, comparePrefixes)
	rules := make([]cidrRule, 0, len(prefixes))
	for _, p := range prefixes {
		rules = append(rules, cidrRule{CIDR: p.String()})
	}
	return rules, nil
}

func buildTargetPorts(specPorts []config.ServicePortSpec) []ciliumPortProtocol {
	type portKey struct {
		port     string
		protocol string
	}
	seen := make(map[portKey]struct{}, len(specPorts))
	ports := make([]ciliumPortProtocol, 0, len(specPorts))
	for _, p := range specPorts {
		key := portKey{port: p.TargetPort, protocol: p.Protocol}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		ports = append(ports, ciliumPortProtocol{
			Port:     p.TargetPort,
			Protocol: p.Protocol,
		})
	}
	slices.SortFunc(ports, comparePortProtocols)
	return ports
}

func comparePortProtocols(a, b ciliumPortProtocol) int {
	aNum, aErr := strconv.Atoi(a.Port)
	bNum, bErr := strconv.Atoi(b.Port)
	switch {
	case aErr == nil && bErr == nil:
		if c := cmp.Compare(aNum, bNum); c != 0 {
			return c
		}
	case aErr == nil:
		return -1
	case bErr == nil:
		return 1
	default:
		if c := cmp.Compare(a.Port, b.Port); c != 0 {
			return c
		}
	}
	return cmp.Compare(a.Protocol, b.Protocol)
}

func managedNamespaces(spec *config.ClusterSpec) []string {
	seen := map[string]struct{}{
		DefaultNamespace:     {},
		KubeSystemNamespace:  {},
		BerthSystemNamespace: {},
	}
	for _, svc := range spec.Network.ExposedServices {
		seen[svc.BackendNamespace] = struct{}{}
	}
	for _, psa := range spec.Security.NamespacePSA {
		seen[psa.Name] = struct{}{}
	}
	for _, extra := range spec.Security.PolicyLock.ExtraNamespaces {
		seen[extra] = struct{}{}
	}
	namespaces := make([]string, 0, len(seen))
	for ns := range seen {
		namespaces = append(namespaces, ns)
	}
	slices.Sort(namespaces)
	return namespaces
}

func managedMeta(name, namespace string) objectMeta {
	return objectMeta{
		Name:      name,
		Namespace: namespace,
		Labels: map[string]string{
			"app.kubernetes.io/managed-by": "berth",
		},
	}
}

func appendUniqueString(dst []string, val string) []string {
	if slices.Contains(dst, val) {
		return dst
	}
	return append(dst, val)
}

func joinYAMLDocuments(docs [][]byte) []byte {
	var buf bytes.Buffer
	written := 0
	for _, doc := range docs {
		trimmed := bytes.TrimSpace(doc)
		if len(trimmed) == 0 {
			continue
		}
		if written > 0 {
			buf.WriteString("---\n")
		}
		buf.Write(trimmed)
		buf.WriteByte('\n')
		written++
	}
	return buf.Bytes()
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

func validateActiveLease(spec *config.ClusterSpec, lease transport.LeaseTuple) error {
	if !lease.IsComplete() {
		return errors.New("lease tuple must be complete")
	}
	if err := spec.ValidateWithBridgeSubnet(lease.BridgeSubnet); err != nil {
		return fmt.Errorf("lease bridge subnet validation: %w", err)
	}
	subnet := lease.BridgeSubnet.Masked()
	if !lease.VMNetGateway.Is4() || lease.VMNetGateway.IsUnspecified() || !subnet.Contains(lease.VMNetGateway) {
		return fmt.Errorf("vmnet gateway %s must be an IPv4 address inside bridge subnet %s", lease.VMNetGateway, subnet)
	}
	if !lease.VMIP.Is4() || lease.VMIP.IsUnspecified() || !subnet.Contains(lease.VMIP) {
		return fmt.Errorf("VM lease IP %s must be an IPv4 address inside bridge subnet %s", lease.VMIP, subnet)
	}
	if lease.VMIP == lease.VMNetGateway {
		return fmt.Errorf("VM lease IP %s must not equal vmnet gateway", lease.VMIP)
	}
	return nil
}
