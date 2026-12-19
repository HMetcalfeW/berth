package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/cni"
	"berth.io/berth/internal/config"
	"berth.io/berth/internal/distro"
	"berth.io/berth/internal/security"
	"berth.io/berth/internal/transport"
)

const (
	nameVBK8S   = "k3s SQLite CIS, Cilium eBPF, and CoreDNS health"
	nameVN3     = "Cilium LB-IPAM, CCNPs, and default-deny network policies"
	nameVBPerim = "Guest k3s API bind, operator kubeconfig, and audit perimeter"
	nameVS10    = "local-path helper digest pin and static local PVs"
)

var (
	gnuStatAccessRe = regexp.MustCompile(`Access:\s*\(([0-7]{4})/[^)]+\)\s+Uid:\s*\(\s*\d+/\s*([^\s)]+)\)\s+Gid:\s*\(\s*\d+/\s*([^\s)]+)\)`)
	nftMarkMatchRe  = regexp.MustCompile(`meta mark &\s+(0x[0-9a-fA-F]+)\s+==\s+(0x[0-9a-fA-F]+)`)
)

func (v *Verifier) checkVBK8S(ctx context.Context) CheckResult {
	p := v.transportPaths()
	spec, _, sshClient, err := v.guestSSHClient()
	if err != nil {
		return failResult(GateVBK8S, nameVBK8S, err)
	}
	ids, err := v.resolveExpectedIdentity()
	if err != nil {
		return failResult(GateVBK8S, nameVBK8S, err)
	}
	if err := v.verifyFileCustody(p.K8sAPICA, 0o600, ids.RootUID, ids.WheelGID); err != nil {
		return failResult(GateVBK8S, nameVBK8S, err)
	}
	caPEM, err := v.readFile(p.K8sAPICA)
	if err != nil {
		return failResult(GateVBK8S, nameVBK8S, fmt.Errorf("read %q: %w", p.K8sAPICA, err))
	}
	if _, err := distro.ValidateServerCAPEM(caPEM); err != nil {
		return failResult(GateVBK8S, nameVBK8S, fmt.Errorf("validate k8s server CA %q: %w", p.K8sAPICA, err))
	}

	client, cleanup, err := v.k8sClient(ctx, spec, sshClient)
	if err != nil {
		return failResult(GateVBK8S, nameVBK8S, err)
	}
	defer cleanup()

	if err := client.Readyz(ctx); err != nil {
		return failResult(GateVBK8S, nameVBK8S, fmt.Errorf("k8s API /readyz: %w", err))
	}
	if err := verifyNamespacePSALabels(
		ctx, client, security.NamespaceKubeSystem,
		config.PSALevelPrivileged, config.PSALevelRestricted, config.PSALevelRestricted,
	); err != nil {
		return failResult(GateVBK8S, nameVBK8S, err)
	}
	if err := verifyCoreWorkloadsStatus(ctx, client); err != nil {
		return failResult(GateVBK8S, nameVBK8S, err)
	}

	diagRes, err := sshClient.Run(ctx, nil, "sudo", "-n", guestMaintHelper, "diag")
	if err != nil {
		return failResult(GateVBK8S, nameVBK8S, fmt.Errorf("collect guest diagnostics: %w", err))
	}
	sections := parseDiagSections(string(diagRes.Stdout))
	if err := verifyBPFToolNet(sections["bpftool net"]); err != nil {
		return failResult(GateVBK8S, nameVBK8S, err)
	}
	if err := verifyCiliumNFTMarks(sections["nftables"]); err != nil {
		return failResult(GateVBK8S, nameVBK8S, err)
	}
	if err := verifyCiliumPostNAT(sections["cilium-nat"]); err != nil {
		return failResult(GateVBK8S, nameVBK8S, err)
	}
	return passResult(GateVBK8S, nameVBK8S, "k8s-api-ca.pem, /readyz, kube-system PSA, core workloads, Cilium wg0-only BPF, marks, and CILIUM_POST_nat verified")
}

func collectK3sConfigCheck(ctx context.Context, sshClient *transport.SSHClient) (map[string]string, error) {
	res, err := sshClient.Run(ctx, nil, "sudo", "-n", guestMaintHelper, "k3s-config-check")
	if err != nil {
		return nil, fmt.Errorf("collect guest k3s-config-check: %w", err)
	}
	return parseDiagSections(string(res.Stdout)), nil
}

func verifyCoreWorkloadsStatus(ctx context.Context, client distro.K8sApplier) error {
	if err := checkDaemonSetReady(ctx, client, security.NamespaceKubeSystem, "cilium"); err != nil {
		return err
	}
	deployments := []struct {
		namespace string
		name      string
	}{
		{namespace: security.NamespaceKubeSystem, name: "cilium-operator"},
		{namespace: security.NamespaceKubeSystem, name: cni.CoreDNSDeploymentName},
		{namespace: distro.LocalPathNamespace, name: "local-path-provisioner"},
	}
	for _, d := range deployments {
		if err := checkDeploymentReady(ctx, client, d.namespace, d.name); err != nil {
			return err
		}
	}
	return nil
}

type k8sDaemonSetDoc struct {
	Metadata struct {
		Generation int64 `json:"generation"`
	} `json:"metadata"`
	Status struct {
		ObservedGeneration     int64 `json:"observedGeneration"`
		DesiredNumberScheduled int32 `json:"desiredNumberScheduled"`
		UpdatedNumberScheduled int32 `json:"updatedNumberScheduled"`
		NumberReady            int32 `json:"numberReady"`
		NumberAvailable        int32 `json:"numberAvailable"`
	} `json:"status"`
}

func checkDaemonSetReady(ctx context.Context, client distro.K8sApplier, namespace, name string) error {
	raw, err := client.GetObject(ctx, "/apis/apps/v1/namespaces/"+namespace+"/daemonsets/"+name)
	if err != nil {
		return fmt.Errorf("get DaemonSet %s/%s: %w", namespace, name, err)
	}
	var ds k8sDaemonSetDoc
	if err := json.Unmarshal(raw, &ds); err != nil {
		return fmt.Errorf("decode DaemonSet %s/%s: %w", namespace, name, err)
	}
	desired := ds.Status.DesiredNumberScheduled
	if desired <= 0 {
		return fmt.Errorf("DaemonSet %s/%s has desiredNumberScheduled=%d", namespace, name, desired)
	}
	if ds.Status.ObservedGeneration < ds.Metadata.Generation ||
		ds.Status.UpdatedNumberScheduled < desired ||
		ds.Status.NumberReady < desired ||
		ds.Status.NumberAvailable < desired {
		return fmt.Errorf("DaemonSet %s/%s not ready (gen=%d/%d updated=%d ready=%d available=%d desired=%d)",
			namespace, name, ds.Status.ObservedGeneration, ds.Metadata.Generation,
			ds.Status.UpdatedNumberScheduled, ds.Status.NumberReady, ds.Status.NumberAvailable, desired)
	}
	return nil
}

type k8sDeploymentDoc struct {
	Metadata struct {
		Generation int64 `json:"generation"`
	} `json:"metadata"`
	Spec struct {
		Replicas *int32 `json:"replicas"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration int64 `json:"observedGeneration"`
		UpdatedReplicas    int32 `json:"updatedReplicas"`
		ReadyReplicas      int32 `json:"readyReplicas"`
		AvailableReplicas  int32 `json:"availableReplicas"`
	} `json:"status"`
}

func checkDeploymentReady(ctx context.Context, client distro.K8sApplier, namespace, name string) error {
	raw, err := client.GetObject(ctx, "/apis/apps/v1/namespaces/"+namespace+"/deployments/"+name)
	if err != nil {
		return fmt.Errorf("get Deployment %s/%s: %w", namespace, name, err)
	}
	var dep k8sDeploymentDoc
	if err := json.Unmarshal(raw, &dep); err != nil {
		return fmt.Errorf("decode Deployment %s/%s: %w", namespace, name, err)
	}
	desired := int32(1)
	if dep.Spec.Replicas != nil {
		desired = *dep.Spec.Replicas
	}
	if desired <= 0 {
		return fmt.Errorf("deployment %s/%s has desired replicas=%d", namespace, name, desired)
	}
	if dep.Status.ObservedGeneration < dep.Metadata.Generation ||
		dep.Status.UpdatedReplicas < desired ||
		dep.Status.ReadyReplicas < desired ||
		dep.Status.AvailableReplicas < desired {
		return fmt.Errorf("deployment %s/%s not ready (gen=%d/%d updated=%d ready=%d available=%d desired=%d)",
			namespace, name, dep.Status.ObservedGeneration, dep.Metadata.Generation,
			dep.Status.UpdatedReplicas, dep.Status.ReadyReplicas, dep.Status.AvailableReplicas, desired)
	}
	return nil
}

func parseDiagSections(diagOut string) map[string]string {
	sections := make(map[string]string)
	var curName string
	var buf strings.Builder
	flush := func() {
		if curName != "" {
			sections[curName] = buf.String()
		}
		buf.Reset()
	}
	for _, rawLine := range strings.Split(diagOut, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if strings.HasPrefix(trimmed, "=== ") && strings.HasSuffix(trimmed, " ===") && len(trimmed) > 8 {
			flush()
			curName = strings.TrimSpace(trimmed[4 : len(trimmed)-4])
			continue
		}
		if curName != "" {
			buf.WriteString(rawLine)
			buf.WriteByte('\n')
		}
	}
	flush()
	return sections
}

func verifyBPFToolNet(output string) error {
	if strings.TrimSpace(output) == "" {
		return errors.New("guest diag output missing bpftool net section")
	}
	var curHook string
	var wg0Attached bool
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasSuffix(line, ":") && !strings.ContainsAny(line, " \t") {
			curHook = strings.TrimSuffix(line, ":")
			continue
		}
		if curHook != "xdp" && curHook != "tc" && curHook != "tcx" {
			continue
		}
		iface := parseBPFToolInterface(line)
		if iface == "" {
			continue
		}
		if iface == "eth0" {
			return fmt.Errorf("bpftool net shows forbidden %s BPF attachment on eth0: %s", curHook, line)
		}
		if iface == "wg0" && isCiliumBPFProg(line) {
			wg0Attached = true
		}
	}
	if !wg0Attached {
		return errors.New("bpftool net found no active Cilium BPF attachment on wg0")
	}
	return nil
}

func isCiliumBPFProg(line string) bool {
	lower := strings.ToLower(line)
	for _, marker := range []string{"bpf_netdev", "from-netdev", "to-netdev", "cil_", "cilium"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func parseBPFToolInterface(line string) string {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	dev, _, _ := strings.Cut(fields[0], "(")
	return dev
}

func extractNFTTableBlock(output, family, name string) (string, bool) {
	var body strings.Builder
	inTable := false
	depth := 0
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if !inTable {
			fields := strings.Fields(line)
			if len(fields) >= 4 && fields[0] == "table" && fields[1] == family && fields[2] == name && strings.Contains(line, "{") {
				inTable = true
				depth = strings.Count(line, "{") - strings.Count(line, "}")
				if depth <= 0 {
					return "", true
				}
			}
			continue
		}
		nextDepth := depth + strings.Count(line, "{") - strings.Count(line, "}")
		if nextDepth <= 0 {
			if idx := strings.LastIndexByte(rawLine, '}'); idx > 0 {
				if rem := strings.TrimSpace(rawLine[:idx]); rem != "" {
					body.WriteString(rem)
					body.WriteByte('\n')
				}
			}
			return body.String(), true
		}
		depth = nextDepth
		body.WriteString(rawLine)
		body.WriteByte('\n')
	}
	return "", false
}

func hasNFTMark(chainBody string, wantMask, wantVal uint64) bool {
	for _, match := range nftMarkMatchRe.FindAllStringSubmatch(chainBody, -1) {
		mask, errMask := strconv.ParseUint(match[1], 0, 32)
		val, errVal := strconv.ParseUint(match[2], 0, 32)
		if errMask != nil || errVal != nil {
			continue
		}
		if mask == wantMask && val == wantVal {
			return true
		}
	}
	return false
}

func verifyCiliumNFTMarks(nftOut string) error {
	if strings.TrimSpace(nftOut) == "" {
		return errors.New("guest diag output missing nftables section for Cilium mark verification")
	}
	tableBody, ok := extractNFTTableBlock(nftOut, "inet", "berth")
	if !ok {
		return errors.New("guest nftables missing table inet berth for Cilium mark verification")
	}
	blocks := parseNFTNamedBlocks(tableBody)
	inputChain, hasInput := blocks["chain input"]
	outputChain, hasOutput := blocks["chain output"]
	if !hasInput || !hasOutput {
		return fmt.Errorf("guest table inet berth missing chains for Cilium mark verification (input=%t, output=%t)", hasInput, hasOutput)
	}
	sawToProxy := hasNFTMark(inputChain, 0xf00, 0x200)
	sawFromProxy := hasNFTMark(outputChain, 0xf00, 0xb00)
	if !sawToProxy || !sawFromProxy {
		return fmt.Errorf("guest table inet berth missing chain-scoped Cilium proxy marks (input to_proxy=%t, output from_proxy=%t)", sawToProxy, sawFromProxy)
	}
	return nil
}

func verifyCiliumPostNAT(natOut string) error {
	if strings.TrimSpace(natOut) == "" {
		return errors.New("guest diag output missing cilium-nat section (chain CILIUM_POST_nat)")
	}
	scope := natOut
	if strings.Contains(natOut, "table ") {
		body, ok := extractNFTTableBlock(natOut, "ip", "nat")
		if !ok {
			return errors.New("guest diag cilium-nat section missing table ip nat")
		}
		scope = body
	}
	blocks := parseNFTNamedBlocks(scope)
	if _, ok := blocks["chain CILIUM_POST_nat"]; !ok {
		return errors.New("guest diag cilium-nat section missing chain CILIUM_POST_nat")
	}
	return nil
}

func (v *Verifier) checkVN3(ctx context.Context) CheckResult {
	spec, _, sshClient, err := v.guestSSHClient()
	if err != nil {
		return failResult(GateVN3, nameVN3, err)
	}
	client, cleanup, err := v.k8sClient(ctx, spec, sshClient)
	if err != nil {
		return failResult(GateVN3, nameVN3, err)
	}
	defer cleanup()

	if err := verifyLBIPPool(ctx, client, spec); err != nil {
		return failResult(GateVN3, nameVN3, err)
	}
	if err := verifyClusterwidePolicies(ctx, client, spec); err != nil {
		return failResult(GateVN3, nameVN3, err)
	}
	if err := verifySystemEgressCNPs(ctx, client); err != nil {
		return failResult(GateVN3, nameVN3, err)
	}
	managedNS := managedPolicyNamespaces(spec)
	if err := verifyDefaultDenyEgressPolicies(ctx, client, managedNS); err != nil {
		return failResult(GateVN3, nameVN3, err)
	}
	if err := verifyExposedServicePolicies(ctx, client, spec.Network.ExposedServices); err != nil {
		return failResult(GateVN3, nameVN3, err)
	}
	return passResult(GateVN3, nameVN3, fmt.Sprintf("LB-IPAM pool, 2 CCNPs, %d default-deny namespaces, and %d exposed service policy pairs verified",
		len(managedNS), len(spec.Network.ExposedServices)))
}

type k8sLBIPPoolDoc struct {
	Spec struct {
		Blocks []struct {
			CIDR string `json:"cidr"`
		} `json:"blocks"`
		ServiceSelector struct {
			MatchLabels map[string]string `json:"matchLabels"`
		} `json:"serviceSelector"`
	} `json:"spec"`
}

func verifyLBIPPool(ctx context.Context, client distro.K8sApplier, spec *config.ClusterSpec) error {
	raw, err := client.GetObject(ctx, "/apis/cilium.io/v2/ciliumloadbalancerippools/"+cni.LBIPPoolName)
	if err != nil {
		return fmt.Errorf("get CiliumLoadBalancerIPPool/%s: %w", cni.LBIPPoolName, err)
	}
	var pool k8sLBIPPoolDoc
	if err := json.Unmarshal(raw, &pool); err != nil {
		return fmt.Errorf("decode CiliumLoadBalancerIPPool/%s: %w", cni.LBIPPoolName, err)
	}
	if got := pool.Spec.ServiceSelector.MatchLabels[cni.ExposureServiceLabelKey]; got != cni.ExposureServiceLabelVal {
		return fmt.Errorf("CiliumLoadBalancerIPPool/%s serviceSelector %s=%q, want %q",
			cni.LBIPPoolName, cni.ExposureServiceLabelKey, got, cni.ExposureServiceLabelVal)
	}
	foundCIDR := false
	for _, blk := range pool.Spec.Blocks {
		if blk.CIDR == spec.Network.VIPPoolCIDR {
			foundCIDR = true
			break
		}
	}
	if !foundCIDR {
		return fmt.Errorf("CiliumLoadBalancerIPPool/%s missing expected VIP pool CIDR %s",
			cni.LBIPPoolName, spec.Network.VIPPoolCIDR)
	}
	return nil
}

type k8sLabelSelectorReq struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values"`
}

type k8sEndpointSelector struct {
	MatchLabels      map[string]string     `json:"matchLabels"`
	MatchExpressions []k8sLabelSelectorReq `json:"matchExpressions"`
}

type k8sCIDRRule struct {
	CIDR   string   `json:"cidr"`
	Except []string `json:"except"`
}

type k8sIngressDenyRule struct {
	FromCIDRSet  []k8sCIDRRule `json:"fromCIDRSet"`
	FromEntities []string      `json:"fromEntities"`
}

type k8sPortProtocol struct {
	Port     string `json:"port"`
	Protocol string `json:"protocol"`
}

type k8sPortRule struct {
	Ports []k8sPortProtocol `json:"ports"`
}

type k8sEgressDenyRule struct {
	ToCIDRSet  []k8sCIDRRule `json:"toCIDRSet"`
	ToEntities []string      `json:"toEntities"`
	ToPorts    []k8sPortRule `json:"toPorts"`
}

type k8sCCNPSpec struct {
	EndpointSelector  k8sEndpointSelector `json:"endpointSelector"`
	EnableDefaultDeny *struct {
		Ingress *bool `json:"ingress"`
		Egress  *bool `json:"egress"`
	} `json:"enableDefaultDeny"`
	IngressDeny []k8sIngressDenyRule `json:"ingressDeny"`
	EgressDeny  []k8sEgressDenyRule  `json:"egressDeny"`
}

type k8sCCNPDoc struct {
	Specs []k8sCCNPSpec `json:"specs"`
}

const (
	ciliumPodNSLabel     = "k8s:io.kubernetes.pod.namespace"
	ciliumPodSALabel     = "k8s:io.cilium.k8s.policy.serviceaccount"
	ciliumBarePodSALabel = "io.cilium.k8s.policy.serviceaccount"
)

var requiredInternalEgressCIDRs = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
}

func verifyClusterwidePolicies(ctx context.Context, client distro.K8sApplier, spec *config.ClusterSpec) error {
	vpnPrefix, err := netip.ParsePrefix(spec.Network.VPNCIDR)
	if err != nil {
		return fmt.Errorf("parse spec vpnCIDR %q: %w", spec.Network.VPNCIDR, err)
	}
	lanPrefix, err := netip.ParsePrefix(spec.Network.LANCIDR)
	if err != nil {
		return fmt.Errorf("parse spec lanCIDR %q: %w", spec.Network.LANCIDR, err)
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return fmt.Errorf("resolve guest VPN IP: %w", err)
	}
	guestVPNHost := netip.PrefixFrom(guestVPN, 32)
	if err := verifyExternalIngressCCNP(ctx, client, spec, vpnPrefix.Masked(), lanPrefix.Masked(), guestVPNHost); err != nil {
		return err
	}
	return verifyInternalEgressCCNP(ctx, client, spec, lanPrefix.Masked(), guestVPNHost)
}

func verifyExternalIngressCCNP(
	ctx context.Context,
	client distro.K8sApplier,
	spec *config.ClusterSpec,
	vpnPrefix, lanPrefix, guestVPNHost netip.Prefix,
) error {
	extRaw, err := client.GetObject(ctx, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyExternalIngressCCNPName)
	if err != nil {
		return fmt.Errorf("get CCNP/%s: %w", cni.DenyExternalIngressCCNPName, err)
	}
	var extDoc k8sCCNPDoc
	if err := json.Unmarshal(extRaw, &extDoc); err != nil {
		return fmt.Errorf("decode CCNP/%s: %w", cni.DenyExternalIngressCCNPName, err)
	}
	if len(extDoc.Specs) == 0 {
		return fmt.Errorf("CCNP/%s has no specs entries", cni.DenyExternalIngressCCNPName)
	}
	allIPv4 := netip.MustParsePrefix("0.0.0.0/0")
	exposedNS := exposedBackendNamespaces(spec.Network.ExposedServices)
	catchAllExcludesExposed := false
	perNSDenyCovered := make(map[string]bool, len(exposedNS))

	for i, sp := range extDoc.Specs {
		if sp.EnableDefaultDeny == nil || sp.EnableDefaultDeny.Ingress == nil || *sp.EnableDefaultDeny.Ingress {
			return fmt.Errorf("CCNP/%s specs[%d] must set enableDefaultDeny.ingress=false", cni.DenyExternalIngressCCNPName, i)
		}
		if !selectorHasNamespaceScope(sp.EndpointSelector) {
			return fmt.Errorf("CCNP/%s specs[%d] endpointSelector must scope %s via Exists or matchLabels",
				cni.DenyExternalIngressCCNPName, i, ciliumPodNSLabel)
		}
		if len(sp.IngressDeny) == 0 {
			return fmt.Errorf("CCNP/%s specs[%d] missing ingressDeny rules", cni.DenyExternalIngressCCNPName, i)
		}
		if len(exposedNS) > 0 {
			if selectorIsCatchAllExcluding(sp.EndpointSelector, exposedNS) {
				catchAllExcludesExposed = true
			}
			if ns := strings.TrimSpace(sp.EndpointSelector.MatchLabels[ciliumPodNSLabel]); ns != "" {
				perNSDenyCovered[ns] = true
			}
		}
		var parents []netip.Prefix
		hasWorld := false
		for _, rule := range sp.IngressDeny {
			if slices.Contains(rule.FromEntities, "world") {
				hasWorld = true
			}
			label := fmt.Sprintf("CCNP/%s specs[%d] fromCIDRSet", cni.DenyExternalIngressCCNPName, i)
			parsedRules, err := verifyCIDRSetRules(rule.FromCIDRSet, label)
			if err != nil {
				return err
			}
			for _, pr := range parsedRules {
				if err := verifyExternalIngressCIDRExcepts(pr, vpnPrefix, lanPrefix, guestVPNHost, label); err != nil {
					return err
				}
				parents = append(parents, pr.parent)
			}
		}
		if len(parents) == 0 {
			return fmt.Errorf("CCNP/%s specs[%d] missing fromCIDRSet rules", cni.DenyExternalIngressCCNPName, i)
		}
		hasAllIPv4 := slices.Contains(parents, allIPv4)
		hasScopedExternal := prefixCoveredBy(parents, vpnPrefix) && prefixCoveredBy(parents, lanPrefix) && hasWorld
		if !hasAllIPv4 && !hasScopedExternal {
			return fmt.Errorf("CCNP/%s specs[%d] ingressDeny must cover 0.0.0.0/0 or (%s, %s, and world entity)",
				cni.DenyExternalIngressCCNPName, i, vpnPrefix, lanPrefix)
		}
	}
	if len(exposedNS) > 0 {
		if !catchAllExcludesExposed {
			return fmt.Errorf("CCNP/%s missing catch-all spec with %s Exists and NotIn covering exposed namespaces %v",
				cni.DenyExternalIngressCCNPName, ciliumPodNSLabel, exposedNS)
		}
		for _, ns := range exposedNS {
			if !perNSDenyCovered[ns] {
				return fmt.Errorf("CCNP/%s missing per-namespace external-ingress deny spec for exposed namespace %q",
					cni.DenyExternalIngressCCNPName, ns)
			}
		}
	}
	return nil
}

func exposedBackendNamespaces(svcs []config.ExposedServiceSpec) []string {
	if len(svcs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(svcs))
	for i := range svcs {
		if ns := strings.TrimSpace(svcs[i].BackendNamespace); ns != "" {
			seen[ns] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for ns := range seen {
		out = append(out, ns)
	}
	slices.Sort(out)
	return out
}

func selectorIsCatchAllExcluding(sel k8sEndpointSelector, exposedNS []string) bool {
	if !selectorHasNSExists(sel) {
		return false
	}
	for _, expr := range sel.MatchExpressions {
		if expr.Key != ciliumPodNSLabel || expr.Operator != "NotIn" {
			continue
		}
		allPresent := true
		for _, ns := range exposedNS {
			if !slices.Contains(expr.Values, ns) {
				allPresent = false
				break
			}
		}
		if allPresent {
			return true
		}
	}
	return false
}

func verifyExternalIngressCIDRExcepts(pr parsedCIDRRule, vpnPrefix, lanPrefix, guestVPNHost netip.Prefix, label string) error {
	if pr.parent == vpnPrefix {
		if len(pr.excepts) != 1 || pr.excepts[0] != guestVPNHost {
			return fmt.Errorf("%s VPN CIDR %s except must contain only %s, got %v", label, vpnPrefix, guestVPNHost, pr.excepts)
		}
		return nil
	}
	if pr.parent == lanPrefix {
		if len(pr.excepts) != 0 {
			return fmt.Errorf("%s LAN CIDR %s must not declare except entries, got %v", label, lanPrefix, pr.excepts)
		}
		return nil
	}
	coversVPN := pr.parent.Bits() <= vpnPrefix.Bits() && pr.parent.Contains(vpnPrefix.Addr())
	coversLAN := pr.parent.Bits() <= lanPrefix.Bits() && pr.parent.Contains(lanPrefix.Addr())
	for _, ex := range pr.excepts {
		if ex.Bits() != 32 {
			return fmt.Errorf("%s CIDR %s except %s must be a /32 host prefix", label, pr.parent, ex)
		}
		if coversVPN && vpnPrefix.Contains(ex.Addr()) && ex != guestVPNHost {
			return fmt.Errorf("%s CIDR %s except %s inside VPN CIDR %s must equal %s", label, pr.parent, ex, vpnPrefix, guestVPNHost)
		}
		if coversLAN && lanPrefix.Contains(ex.Addr()) {
			return fmt.Errorf("%s CIDR %s must not exempt LAN host %s", label, pr.parent, ex)
		}
	}
	return nil
}

func allowedInternalEgressExcepts(spec *config.ClusterSpec, guestVPNHost netip.Prefix) ([]netip.Prefix, error) {
	podCIDR, err := netip.ParsePrefix(spec.Kubernetes.PodCIDR)
	if err != nil {
		return nil, fmt.Errorf("parse spec podCIDR %q: %w", spec.Kubernetes.PodCIDR, err)
	}
	svcCIDR, err := netip.ParsePrefix(spec.Kubernetes.ServiceCIDR)
	if err != nil {
		return nil, fmt.Errorf("parse spec serviceCIDR %q: %w", spec.Kubernetes.ServiceCIDR, err)
	}
	vipCIDR, err := netip.ParsePrefix(spec.Network.VIPPoolCIDR)
	if err != nil {
		return nil, fmt.Errorf("parse spec vipPoolCIDR %q: %w", spec.Network.VIPPoolCIDR, err)
	}
	return []netip.Prefix{
		podCIDR.Masked(),
		svcCIDR.Masked(),
		vipCIDR.Masked(),
		guestVPNHost,
	}, nil
}

func verifyInternalEgressCCNP(ctx context.Context, client distro.K8sApplier, spec *config.ClusterSpec, lanPrefix, guestVPNHost netip.Prefix) error {
	allowedExcepts, err := allowedInternalEgressExcepts(spec, guestVPNHost)
	if err != nil {
		return err
	}
	intRaw, err := client.GetObject(ctx, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyInternalEgressCCNPName)
	if err != nil {
		return fmt.Errorf("get CCNP/%s: %w", cni.DenyInternalEgressCCNPName, err)
	}
	var intDoc k8sCCNPDoc
	if err := json.Unmarshal(intRaw, &intDoc); err != nil {
		return fmt.Errorf("decode CCNP/%s: %w", cni.DenyInternalEgressCCNPName, err)
	}
	if len(intDoc.Specs) < 2 {
		return fmt.Errorf("CCNP/%s must define 2 ServiceAccount-partitioned specs, got %d", cni.DenyInternalEgressCCNPName, len(intDoc.Specs))
	}
	var sawNSExists, sawSAPartition bool
	for i, sp := range intDoc.Specs {
		if sp.EnableDefaultDeny == nil || sp.EnableDefaultDeny.Egress == nil || *sp.EnableDefaultDeny.Egress {
			return fmt.Errorf("CCNP/%s specs[%d] must set enableDefaultDeny.egress=false", cni.DenyInternalEgressCCNPName, i)
		}
		if !selectorHasNamespaceScope(sp.EndpointSelector) {
			return fmt.Errorf("CCNP/%s specs[%d] endpointSelector must scope %s via Exists or matchLabels",
				cni.DenyInternalEgressCCNPName, i, ciliumPodNSLabel)
		}
		if selectorHasNSExists(sp.EndpointSelector) {
			sawNSExists = true
		}
		if selectorHasSAPartition(sp.EndpointSelector) {
			sawSAPartition = true
		}
		if len(sp.EgressDeny) == 0 {
			return fmt.Errorf("CCNP/%s specs[%d] missing egressDeny rules", cni.DenyInternalEgressCCNPName, i)
		}
		var parents []netip.Prefix
		for _, rule := range sp.EgressDeny {
			parsedRules, err := verifyCIDRSetRules(rule.ToCIDRSet, fmt.Sprintf("CCNP/%s specs[%d] toCIDRSet", cni.DenyInternalEgressCCNPName, i))
			if err != nil {
				return err
			}
			for _, pr := range parsedRules {
				for _, ex := range pr.excepts {
					if !prefixCoveredBy(allowedExcepts, ex) {
						return fmt.Errorf("CCNP/%s specs[%d] toCIDRSet CIDR %s except %s is outside allowed spec CIDRs",
							cni.DenyInternalEgressCCNPName, i, pr.parent, ex)
					}
				}
				parents = append(parents, pr.parent)
			}
		}
		for _, reqCIDR := range requiredInternalEgressCIDRs {
			if !prefixCoveredBy(parents, reqCIDR) {
				return fmt.Errorf("CCNP/%s specs[%d] egressDeny toCIDRSet missing required private CIDR %s",
					cni.DenyInternalEgressCCNPName, i, reqCIDR)
			}
		}
		if !prefixCoveredBy(parents, lanPrefix) {
			return fmt.Errorf("CCNP/%s specs[%d] egressDeny toCIDRSet must cover LAN CIDR %s", cni.DenyInternalEgressCCNPName, i, lanPrefix)
		}
		if err := verifyHostMgmtPortDenies(sp.EgressDeny, fmt.Sprintf("CCNP/%s specs[%d]", cni.DenyInternalEgressCCNPName, i)); err != nil {
			return err
		}
	}
	if !sawNSExists || !sawSAPartition {
		return fmt.Errorf("CCNP/%s must partition namespaces (nsExists=%t) and ServiceAccount (saPartition=%t)",
			cni.DenyInternalEgressCCNPName, sawNSExists, sawSAPartition)
	}
	return nil
}

func verifyHostMgmtPortDenies(rules []k8sEgressDenyRule, label string) error {
	for _, entity := range []string{"host", "remote-node"} {
		for _, port := range []string{"22", "10250"} {
			if !egressDenyBlocksEntityTCPPort(rules, entity, port) {
				return fmt.Errorf("%s egressDeny must block entity %q TCP port %s", label, entity, port)
			}
		}
	}
	return nil
}

func egressDenyBlocksEntityTCPPort(rules []k8sEgressDenyRule, entity, port string) bool {
	for _, r := range rules {
		if !slices.Contains(r.ToEntities, entity) {
			continue
		}
		if len(r.ToPorts) == 0 {
			return true
		}
		for _, pr := range r.ToPorts {
			for _, p := range pr.Ports {
				proto := strings.ToUpper(strings.TrimSpace(p.Protocol))
				if strings.TrimSpace(p.Port) == port && (proto == "" || proto == "TCP" || proto == "ANY") {
					return true
				}
			}
		}
	}
	return false
}

type parsedCIDRRule struct {
	parent  netip.Prefix
	excepts []netip.Prefix
}

func selectorHasNamespaceScope(sel k8sEndpointSelector) bool {
	if strings.TrimSpace(sel.MatchLabels[ciliumPodNSLabel]) != "" {
		return true
	}
	return selectorHasNSExists(sel)
}

func selectorHasNSExists(sel k8sEndpointSelector) bool {
	for _, expr := range sel.MatchExpressions {
		if expr.Key == ciliumPodNSLabel && expr.Operator == "Exists" {
			return true
		}
	}
	return false
}

func selectorHasSAPartition(sel k8sEndpointSelector) bool {
	for _, expr := range sel.MatchExpressions {
		if (expr.Key == ciliumPodSALabel || expr.Key == ciliumBarePodSALabel) &&
			(expr.Operator == "NotIn" || expr.Operator == "In") &&
			len(expr.Values) > 0 {
			return true
		}
	}
	return false
}

func verifyCIDRSetRules(rules []k8sCIDRRule, label string) ([]parsedCIDRRule, error) {
	parsed := make([]parsedCIDRRule, 0, len(rules))
	for _, r := range rules {
		parent, err := netip.ParsePrefix(strings.TrimSpace(r.CIDR))
		if err != nil || !parent.Addr().Is4() {
			return nil, fmt.Errorf("%s has invalid IPv4 CIDR %q", label, r.CIDR)
		}
		parent = parent.Masked()
		excepts := make([]netip.Prefix, 0, len(r.Except))
		for _, ex := range r.Except {
			child, err := netip.ParsePrefix(strings.TrimSpace(ex))
			if err != nil || !child.Addr().Is4() {
				return nil, fmt.Errorf("%s CIDR %s has invalid IPv4 except %q", label, parent, ex)
			}
			child = child.Masked()
			if child.Bits() <= parent.Bits() || !parent.Contains(child.Addr()) {
				return nil, fmt.Errorf("%s CIDR %s except %q must be a strict subset of %s", label, parent, ex, parent)
			}
			excepts = append(excepts, child)
		}
		parsed = append(parsed, parsedCIDRRule{parent: parent, excepts: excepts})
	}
	return parsed, nil
}

func prefixCoveredBy(parents []netip.Prefix, target netip.Prefix) bool {
	for _, p := range parents {
		if p.Bits() <= target.Bits() && p.Contains(target.Addr()) {
			return true
		}
	}
	return false
}

type k8sCNPDoc struct {
	Spec struct {
		EndpointSelector struct {
			MatchLabels map[string]string `json:"matchLabels"`
		} `json:"endpointSelector"`
		Ingress []any `json:"ingress"`
		Egress  []any `json:"egress"`
	} `json:"spec"`
}

func verifySystemEgressCNPs(ctx context.Context, client distro.K8sApplier) error {
	targets := []struct {
		namespace string
		name      string
	}{
		{namespace: cni.KubeSystemNamespace, name: cni.CoreDNSEgressCNPName},
		{namespace: cni.LocalPathNamespace, name: cni.LocalPathEgressCNPName},
	}
	for _, t := range targets {
		raw, err := client.GetObject(ctx, "/apis/cilium.io/v2/namespaces/"+t.namespace+"/ciliumnetworkpolicies/"+t.name)
		if err != nil {
			return fmt.Errorf("get CNP %s/%s: %w", t.namespace, t.name, err)
		}
		var doc k8sCNPDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("decode CNP %s/%s: %w", t.namespace, t.name, err)
		}
		if len(doc.Spec.Egress) == 0 {
			return fmt.Errorf("CNP %s/%s has no egress rules", t.namespace, t.name)
		}
	}
	return nil
}

type k8sNetPolDoc struct {
	Spec struct {
		PodSelector struct {
			MatchLabels      map[string]string `json:"matchLabels"`
			MatchExpressions []any             `json:"matchExpressions"`
		} `json:"podSelector"`
		PolicyTypes []string `json:"policyTypes"`
		Ingress     []any    `json:"ingress"`
		Egress      []any    `json:"egress"`
	} `json:"spec"`
}

func verifyDefaultDenyEgressPolicies(ctx context.Context, client distro.K8sApplier, namespaces []string) error {
	for _, ns := range namespaces {
		apiPath := "/apis/networking.k8s.io/v1/namespaces/" + ns + "/networkpolicies/" + cni.DefaultDenyEgressNetPolName
		raw, err := client.GetObject(ctx, apiPath)
		if err != nil {
			return fmt.Errorf("get NetworkPolicy %s/%s: %w", ns, cni.DefaultDenyEgressNetPolName, err)
		}
		var np k8sNetPolDoc
		if err := json.Unmarshal(raw, &np); err != nil {
			return fmt.Errorf("decode NetworkPolicy %s/%s: %w", ns, cni.DefaultDenyEgressNetPolName, err)
		}
		if len(np.Spec.PodSelector.MatchLabels) != 0 || len(np.Spec.PodSelector.MatchExpressions) != 0 {
			return fmt.Errorf("NetworkPolicy %s/%s must select all pods (empty podSelector)", ns, cni.DefaultDenyEgressNetPolName)
		}
		if !slices.Contains(np.Spec.PolicyTypes, "Egress") {
			return fmt.Errorf("NetworkPolicy %s/%s missing Egress policyType", ns, cni.DefaultDenyEgressNetPolName)
		}
		if len(np.Spec.Egress) != 0 {
			return fmt.Errorf("NetworkPolicy %s/%s must have empty egress rules, got %d", ns, cni.DefaultDenyEgressNetPolName, len(np.Spec.Egress))
		}
	}
	return nil
}

func verifyExposedServicePolicies(ctx context.Context, client distro.K8sApplier, svcs []config.ExposedServiceSpec) error {
	const ciliumSALabel = "io.cilium.k8s.policy.serviceaccount"
	for i := range svcs {
		svc := &svcs[i]
		denyName := "berth-deny-ingress-" + svc.Name
		denyPath := "/apis/networking.k8s.io/v1/namespaces/" + svc.BackendNamespace + "/networkpolicies/" + denyName
		denyRaw, err := client.GetObject(ctx, denyPath)
		if err != nil {
			return fmt.Errorf("get exposed deny NetworkPolicy %s/%s: %w", svc.BackendNamespace, denyName, err)
		}
		var denyNP k8sNetPolDoc
		if err := json.Unmarshal(denyRaw, &denyNP); err != nil {
			return fmt.Errorf("decode exposed deny NetworkPolicy %s/%s: %w", svc.BackendNamespace, denyName, err)
		}
		if !slices.Contains(denyNP.Spec.PolicyTypes, "Ingress") || len(denyNP.Spec.Ingress) != 0 {
			return fmt.Errorf("exposed deny NetworkPolicy %s/%s must enforce empty Ingress policy", svc.BackendNamespace, denyName)
		}
		if !maps.Equal(denyNP.Spec.PodSelector.MatchLabels, svc.Selector) {
			return fmt.Errorf("exposed deny NetworkPolicy %s/%s podSelector does not match service selector", svc.BackendNamespace, denyName)
		}

		allowName := "berth-allow-ingress-" + svc.Name
		allowPath := "/apis/cilium.io/v2/namespaces/" + svc.BackendNamespace + "/ciliumnetworkpolicies/" + allowName
		allowRaw, err := client.GetObject(ctx, allowPath)
		if err != nil {
			return fmt.Errorf("get exposed allow CNP %s/%s: %w", svc.BackendNamespace, allowName, err)
		}
		var allowCNP k8sCNPDoc
		if err := json.Unmarshal(allowRaw, &allowCNP); err != nil {
			return fmt.Errorf("decode exposed allow CNP %s/%s: %w", svc.BackendNamespace, allowName, err)
		}
		if gotSA := allowCNP.Spec.EndpointSelector.MatchLabels[ciliumSALabel]; gotSA != svc.BackendServiceAccount {
			return fmt.Errorf("exposed allow CNP %s/%s serviceAccount=%q, want %q",
				svc.BackendNamespace, allowName, gotSA, svc.BackendServiceAccount)
		}
		for k, wantVal := range svc.Selector {
			if gotVal := allowCNP.Spec.EndpointSelector.MatchLabels[k]; gotVal != wantVal {
				return fmt.Errorf("exposed allow CNP %s/%s selector %s=%q, want %q",
					svc.BackendNamespace, allowName, k, gotVal, wantVal)
			}
		}
		if len(allowCNP.Spec.Ingress) == 0 {
			return fmt.Errorf("exposed allow CNP %s/%s has no ingress rules", svc.BackendNamespace, allowName)
		}
	}
	return nil
}

func managedPolicyNamespaces(spec *config.ClusterSpec) []string {
	seen := map[string]struct{}{
		cni.DefaultNamespace:     {},
		cni.KubeSystemNamespace:  {},
		cni.BerthSystemNamespace: {},
	}
	seen[cni.LocalPathNamespace] = struct{}{}
	for i := range spec.Network.ExposedServices {
		seen[spec.Network.ExposedServices[i].BackendNamespace] = struct{}{}
	}
	for _, psa := range spec.Security.NamespacePSA {
		seen[psa.Name] = struct{}{}
	}
	for _, extra := range spec.Security.PolicyLock.ExtraNamespaces {
		seen[extra] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for ns := range seen {
		out = append(out, ns)
	}
	slices.Sort(out)
	return out
}

func (v *Verifier) checkVBPerim(ctx context.Context) CheckResult {
	_, guestVPN, sshClient, err := v.guestSSHClient()
	if err != nil {
		return failResult(GateVBPerim, nameVBPerim, err)
	}
	ssRes, err := sshClient.Run(ctx, nil, "sudo", "-n", guestMaintHelper, "ss-tlnp")
	if err != nil {
		return failResult(GateVBPerim, nameVBPerim, fmt.Errorf("inspect guest TCP listeners: %w", err))
	}
	if err := verifyK3sAPIListeners(string(ssRes.Stdout), guestVPN); err != nil {
		return failResult(GateVBPerim, nameVBPerim, err)
	}
	kcRes, err := sshClient.Run(ctx, nil, "sudo", "-n", distro.KubeconfigScriptPath)
	if err != nil {
		return failResult(GateVBPerim, nameVBPerim, fmt.Errorf("mint guest operator kubeconfig: %w", err))
	}
	_, leaf, err := distro.ParseKubeconfigClientCreds(kcRes.Stdout, v.now())
	if err != nil {
		return failResult(GateVBPerim, nameVBPerim, fmt.Errorf("verify minted operator kubeconfig: %w", err))
	}
	sections, err := collectK3sConfigCheck(ctx, sshClient)
	if err != nil {
		return failResult(GateVBPerim, nameVBPerim, err)
	}
	if err := verifyGNUStatModeOwner(sections["audit-dir-stat"], distro.AuditLogDir, "2750", "root", distro.AuditGroupName); err != nil {
		return failResult(GateVBPerim, nameVBPerim, err)
	}
	return passResult(GateVBPerim, nameVBPerim, fmt.Sprintf("k3s API bound exclusively to %s:6443, operator cert CN=%s valid until %s, audit dir 2750 root:%s",
		guestVPN, leaf.Subject.CommonName, leaf.NotAfter.UTC().Format("15:04:05Z"), distro.AuditGroupName))
}

func verifyK3sAPIListeners(ssOut, guestVPN string) error {
	wantAddr := guestVPN + ":" + strconv.Itoa(distro.DefaultK8sAPIPort)
	portSuffix := ":" + strconv.Itoa(distro.DefaultK8sAPIPort)
	foundExpected := false
	for _, rawLine := range strings.Split(ssOut, "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) < 5 || fields[0] != "LISTEN" {
			continue
		}
		localAddr := fields[3]
		if !strings.HasSuffix(localAddr, portSuffix) {
			continue
		}
		if localAddr != wantAddr {
			return fmt.Errorf("k3s API port 6443 listener on disallowed address %q (want only %s)", localAddr, wantAddr)
		}
		foundExpected = true
	}
	if !foundExpected {
		return fmt.Errorf("k3s API listener on %s not found", wantAddr)
	}
	return nil
}

func verifyGNUStatModeOwner(statOut, path, wantMode, wantUser, wantGroup string) error {
	m := gnuStatAccessRe.FindStringSubmatch(statOut)
	if len(m) != 4 {
		return fmt.Errorf("unable to parse stat output for %s", path)
	}
	gotMode, gotUser, gotGroup := m[1], m[2], m[3]
	if gotMode != wantMode {
		return fmt.Errorf("guest path %s mode %s != expected %s", path, gotMode, wantMode)
	}
	if gotUser != wantUser || gotGroup != wantGroup {
		return fmt.Errorf("guest path %s owned by %s:%s, want %s:%s", path, gotUser, gotGroup, wantUser, wantGroup)
	}
	return nil
}

func (v *Verifier) checkVS10(ctx context.Context) CheckResult {
	spec, _, sshClient, err := v.guestSSHClient()
	if err != nil {
		return failResult(GateVS10, nameVS10, err)
	}
	client, cleanup, err := v.k8sClient(ctx, spec, sshClient)
	if err != nil {
		return failResult(GateVS10, nameVS10, err)
	}
	defer cleanup()

	if err := verifyLocalPathHelperConfig(ctx, client, spec); err != nil {
		return failResult(GateVS10, nameVS10, err)
	}
	if err := verifyStaticLocalStorage(ctx, client, spec); err != nil {
		return failResult(GateVS10, nameVS10, err)
	}
	return passResult(GateVS10, nameVS10, fmt.Sprintf("local-path helper digest pin and %d static local PersistentVolumes verified",
		len(spec.Kubernetes.LocalVolumes)))
}

type k8sConfigMapDoc struct {
	Data map[string]string `json:"data"`
}

type helperPodSpecDoc struct {
	Spec struct {
		AutomountServiceAccountToken *bool `yaml:"automountServiceAccountToken"`
		Containers                   []struct {
			Name  string `yaml:"name"`
			Image string `yaml:"image"`
		} `yaml:"containers"`
	} `yaml:"spec"`
}

func verifyLocalPathHelperConfig(ctx context.Context, client distro.K8sApplier, spec *config.ClusterSpec) error {
	wantImg, err := distro.EffectiveLocalPathHelperImage(spec)
	if err != nil {
		return err
	}
	apiPath := "/api/v1/namespaces/" + distro.LocalPathNamespace + "/configmaps/local-path-config"
	raw, err := client.GetObject(ctx, apiPath)
	if err != nil {
		return fmt.Errorf("get ConfigMap %s/local-path-config: %w", distro.LocalPathNamespace, err)
	}
	var cm k8sConfigMapDoc
	if err := json.Unmarshal(raw, &cm); err != nil {
		return fmt.Errorf("decode ConfigMap %s/local-path-config: %w", distro.LocalPathNamespace, err)
	}
	helperYAML := strings.TrimSpace(cm.Data["helperPod.yaml"])
	if helperYAML == "" {
		return errors.New("local-path-config missing helperPod.yaml key")
	}
	var pod helperPodSpecDoc
	if err := yaml.Unmarshal([]byte(helperYAML), &pod); err != nil {
		return fmt.Errorf("decode local-path-config helperPod.yaml: %w", err)
	}
	if pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
		return errors.New("local-path-config helperPod.yaml must set automountServiceAccountToken: false")
	}
	if len(pod.Spec.Containers) == 0 {
		return errors.New("local-path-config helperPod.yaml defines zero containers")
	}
	for _, c := range pod.Spec.Containers {
		if !strings.Contains(c.Image, "@sha256:") || c.Image != wantImg {
			return fmt.Errorf("local-path helper container %q image %q != expected digest-pinned %q", c.Name, c.Image, wantImg)
		}
	}
	return nil
}

type k8sStorageClassDoc struct {
	Provisioner       string `json:"provisioner"`
	ReclaimPolicy     string `json:"reclaimPolicy"`
	VolumeBindingMode string `json:"volumeBindingMode"`
}

type k8sPersistentVolumeDoc struct {
	Spec struct {
		Capacity                      map[string]string `json:"capacity"`
		PersistentVolumeReclaimPolicy string            `json:"persistentVolumeReclaimPolicy"`
		StorageClassName              string            `json:"storageClassName"`
		Local                         *struct {
			Path string `json:"path"`
		} `json:"local"`
	} `json:"spec"`
}

func verifyStaticLocalStorage(ctx context.Context, client distro.K8sApplier, spec *config.ClusterSpec) error {
	scRaw, err := client.GetObject(ctx, "/apis/storage.k8s.io/v1/storageclasses/"+distro.StaticLocalStorageClassName)
	if err != nil {
		return fmt.Errorf("get StorageClass/%s: %w", distro.StaticLocalStorageClassName, err)
	}
	var sc k8sStorageClassDoc
	if err := json.Unmarshal(scRaw, &sc); err != nil {
		return fmt.Errorf("decode StorageClass/%s: %w", distro.StaticLocalStorageClassName, err)
	}
	if sc.Provisioner != "kubernetes.io/no-provisioner" || sc.ReclaimPolicy != "Retain" || sc.VolumeBindingMode != "WaitForFirstConsumer" {
		return fmt.Errorf("StorageClass/%s invalid configuration (provisioner=%q reclaimPolicy=%q bindingMode=%q)",
			distro.StaticLocalStorageClassName, sc.Provisioner, sc.ReclaimPolicy, sc.VolumeBindingMode)
	}
	for _, vol := range spec.Kubernetes.LocalVolumes {
		pvName := "berth-vol-" + vol.Name
		pvRaw, err := client.GetObject(ctx, "/api/v1/persistentvolumes/"+pvName)
		if err != nil {
			return fmt.Errorf("get PersistentVolume/%s: %w", pvName, err)
		}
		var pv k8sPersistentVolumeDoc
		if err := json.Unmarshal(pvRaw, &pv); err != nil {
			return fmt.Errorf("decode PersistentVolume/%s: %w", pvName, err)
		}
		if pv.Spec.PersistentVolumeReclaimPolicy != "Retain" {
			return fmt.Errorf("PersistentVolume/%s reclaimPolicy=%q, want Retain", pvName, pv.Spec.PersistentVolumeReclaimPolicy)
		}
		if pv.Spec.StorageClassName != distro.StaticLocalStorageClassName {
			return fmt.Errorf("PersistentVolume/%s storageClassName=%q, want %q", pvName, pv.Spec.StorageClassName, distro.StaticLocalStorageClassName)
		}
		wantPath := config.EffectiveVolumeMountPath(vol)
		if pv.Spec.Local == nil || pv.Spec.Local.Path != wantPath {
			gotPath := ""
			if pv.Spec.Local != nil {
				gotPath = pv.Spec.Local.Path
			}
			return fmt.Errorf("PersistentVolume/%s local.path=%q, want %q", pvName, gotPath, wantPath)
		}
		wantSize := strconv.Itoa(vol.SizeGiB) + "Gi"
		if pv.Spec.Capacity["storage"] != wantSize {
			return fmt.Errorf("PersistentVolume/%s capacity.storage=%q, want %q", pvName, pv.Spec.Capacity["storage"], wantSize)
		}
	}
	return nil
}
