package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"berth.io/berth/internal/config"
)

// PFReadyMode selects which anchor rule profiles satisfy CheckPFReady.
type PFReadyMode int

const (
	// PFReadyAny accepts either the validated pre-lease ruleset or the validated
	// active-lease isolation ruleset (used by io.berth.vm and io.berth.wg).
	PFReadyAny PFReadyMode = iota
	// PFReadyPreLeaseOnly strictly requires the pre-lease ruleset before Phase A first boot.
	PFReadyPreLeaseOnly
)

const (
	defaultPFTickInterval = 20 * time.Second
	maxWatchPollInterval  = time.Second
	maxCAPEMBytes         = 64 * 1024
)

var (
	ipv4PortPattern    = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3}):(\d+)`)
	activeDNSPattern   = regexp.MustCompile(`from\s+(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\s+to\s+(\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?:=\s+)?(?:53|domain)\b`)
	pfTokenPattern     = regexp.MustCompile(`Token\s*:\s*([0-9]+)`)
	staticBlockedCIDRs = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4"}
)

// PFAnchorState captures the runtime inputs for rendering /etc/pf.anchors/io.berth.
type PFAnchorState struct {
	BridgeSubnet  netip.Prefix
	VMNetGateway  netip.Addr
	VMIP          netip.Addr
	OperatorUtun  string
	IngressOpen   bool
	IPForwarding  bool
	ExternalIface string
	BridgeIface   string
}

// LeaseTuple uniquely identifies the live guest vmnet gateway and VM lease IP.
type LeaseTuple struct {
	BridgeSubnet netip.Prefix
	VMNetGateway netip.Addr
	VMIP         netip.Addr
}

// IsComplete reports whether all three lease fields hold valid IPv4 values.
func (l LeaseTuple) IsComplete() bool {
	return l.BridgeSubnet.IsValid() && l.VMNetGateway.IsValid() && l.VMIP.IsValid()
}

// K8sReconciler is an optional WP1.2 hook invoked by PFSupervisor when the live
// vmnet lease tuple or /var/db/berth/k8s-api-ca.pem digest changes.
type K8sReconciler interface {
	ReconcileLease(ctx context.Context, spec *config.ClusterSpec, lease LeaseTuple, caPEM []byte) error
}

// RenderPFConf renders /etc/pf.berth.conf preserving com.apple/* and
// com.apple.internet-sharing/* anchors while attaching io.berth ahead of them.
func RenderPFConf(anchorPath string) string {
	if anchorPath == "" {
		anchorPath = DefaultPaths().PFAnchor
	}
	var b strings.Builder
	b.WriteString("scrub-anchor \"com.apple/*\"\n")
	b.WriteString("nat-anchor \"com.apple/*\"\n")
	b.WriteString("nat-anchor \"com.apple.internet-sharing/*\"\n")
	b.WriteString("rdr-anchor \"io.berth\"\n")
	b.WriteString("rdr-anchor \"com.apple/*\"\n")
	b.WriteString("rdr-anchor \"com.apple.internet-sharing/*\"\n")
	b.WriteString("dummynet-anchor \"com.apple/*\"\n")
	b.WriteString("anchor \"io.berth\"\n")
	b.WriteString("anchor \"com.apple/*\"\n")
	b.WriteString("anchor \"com.apple.internet-sharing/*\"\n")
	b.WriteString("load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n")
	fmt.Fprintf(&b, "load anchor \"io.berth\" from %q\n", anchorPath)
	return b.String()
}

// RenderPFAnchor renders /etc/pf.anchors/io.berth in either pre-lease mode
// (using Darwin's built-in (self) group so pfctl parses before bridge100 exists)
// or active-lease mode (Rules 1-4).
func RenderPFAnchor(spec *config.ClusterSpec, state PFAnchorState) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}
	if state.OperatorUtun != "" {
		if err := ValidateUtunName(state.OperatorUtun); err != nil {
			return "", err
		}
	}
	extIface := state.ExternalIface
	if extIface == "" {
		extIface = ExternalInterface
	}
	brIface := state.BridgeIface
	if brIface == "" {
		brIface = BridgeInterface
	}
	if !state.BridgeSubnet.IsValid() || !state.VMNetGateway.IsValid() || !state.VMIP.IsValid() {
		return renderPreLeaseAnchor(spec, brIface, state.OperatorUtun), nil
	}
	return renderActiveAnchor(spec, state, extIface, brIface)
}

func renderPreLeaseAnchor(spec *config.ClusterSpec, brIface, opUtun string) string {
	var b strings.Builder
	b.WriteString("# berth pre-lease isolation ruleset (fail-closed)\n")
	fmt.Fprintf(&b, "block drop out quick on %s inet proto udp from ! (self) to any port %d\n", brIface, WireGuardPort)
	fmt.Fprintf(&b, "pass in quick on %s inet proto udp from any port 68 to any port 67\n", brIface)
	fmt.Fprintf(&b, "pass out quick on %s inet proto udp from (self) port 67 to any port 68\n", brIface)
	fmt.Fprintf(&b, "pass in quick on %s inet proto { udp, tcp } from any to (self) port 53 keep state\n", brIface)
	fmt.Fprintf(&b, "block drop in quick on %s from any to (self)\n", brIface)
	fmt.Fprintf(&b, "block drop in quick on %s inet6 all\n", brIface)
	fmt.Fprintf(&b, "block drop in quick on %s inet from any to { %s, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 224.0.0.0/4 }\n",
		brIface, spec.Network.LANCIDR)
	fmt.Fprintf(&b, "block drop in quick on %s inet proto udp from any port %d to any\n", brIface, WireGuardPort)
	writeOperatorUtunRules(&b, opUtun)
	return b.String()
}

func renderActiveAnchor(spec *config.ClusterSpec, state PFAnchorState, extIface, brIface string) (string, error) {
	if err := spec.ValidateWithBridgeSubnet(state.BridgeSubnet); err != nil {
		return "", fmt.Errorf("bridge100 disjointness check: %w", err)
	}
	subnet := state.BridgeSubnet.Masked()
	if !subnet.Contains(state.VMNetGateway) || !state.VMNetGateway.Is4() {
		return "", fmt.Errorf("vmnet gateway %s is outside bridge subnet %s", state.VMNetGateway, subnet)
	}
	if !subnet.Contains(state.VMIP) || !state.VMIP.Is4() {
		return "", fmt.Errorf("VM lease IP %s is outside bridge subnet %s", state.VMIP, subnet)
	}
	if state.VMIP == state.VMNetGateway {
		return "", fmt.Errorf("VM lease IP %s must not equal vmnet gateway", state.VMIP)
	}

	allowedSrc := spec.Network.LANCIDR
	if spec.Network.Profile == config.ProfileRoamingWG {
		allowedSrc = "any"
	}

	var b strings.Builder
	b.WriteString("# berth active-lease isolation ruleset\n")
	// Translation rules (rdr) must precede filter rules in Darwin pf.
	if state.IngressOpen && state.IPForwarding {
		fmt.Fprintf(&b, "rdr pass on %s inet proto udp from %s to (%s) port %d -> %s port %d\n",
			extIface, allowedSrc, extIface, WireGuardPort, state.VMIP, WireGuardPort)
		fmt.Fprintf(&b, "pass out quick on %s inet proto udp from %s to %s port %d keep state\n",
			brIface, allowedSrc, state.VMIP, WireGuardPort)
	}
	// Rule 2: unconditional external :51820 cutoff & external -> bridge100 block.
	fmt.Fprintf(&b, "block drop out quick on %s inet proto udp from ! (self) to %s port %d\n", brIface, subnet, WireGuardPort)
	fmt.Fprintf(&b, "block drop in quick on %s inet from any to %s\n", extIface, subnet)
	// Rule 3: bridge100 DHCP/DNS allow + host/LAN/RFC1918/IPv6/unsolicited-51820 isolation.
	fmt.Fprintf(&b, "pass out quick on %s inet from (self) to { %s, 255.255.255.255 } keep state\n", brIface, subnet)
	fmt.Fprintf(&b, "pass in quick on %s inet proto udp from { 0.0.0.0, %s } port 68 to { 255.255.255.255, %s } port 67\n",
		brIface, subnet, state.VMNetGateway)
	fmt.Fprintf(&b, "pass in quick on %s inet proto { udp, tcp } from %s to %s port 53 keep state\n",
		brIface, subnet, state.VMNetGateway)
	fmt.Fprintf(&b, "block drop in quick on %s from any to (self)\n", brIface)
	fmt.Fprintf(&b, "block drop in quick on %s inet6 all\n", brIface)
	fmt.Fprintf(&b, "block drop in quick on %s inet from any to { %s, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 224.0.0.0/4 }\n",
		brIface, spec.Network.LANCIDR)
	fmt.Fprintf(&b, "block drop in quick on %s inet proto udp from any port %d to any\n", brIface, WireGuardPort)
	writeOperatorUtunRules(&b, state.OperatorUtun)
	return b.String(), nil
}

func writeOperatorUtunRules(b *strings.Builder, opUtun string) {
	if opUtun == "" {
		return
	}
	fmt.Fprintf(b, "pass out quick on %s all keep state\n", opUtun)
	fmt.Fprintf(b, "block drop in quick on %s all\n", opUtun)
}

// ValidateRootPFRules verifies Condition (b) of PF readiness: the active root
// filter (pfctl -sr) and translation (pfctl -sn) rulesets attach io.berth ahead
// of com.apple/* and com.apple.internet-sharing/*.
func ValidateRootPFRules(filterOut, natOut string) error {
	if err := checkAnchorOrder(filterOut, "anchor \"io.berth\"", []string{
		"anchor \"com.apple/*\"",
		"anchor \"com.apple.internet-sharing/*\"",
	}); err != nil {
		return fmt.Errorf("root filter ruleset: %w", err)
	}
	if !containsLineToken(natOut, "nat-anchor \"com.apple/*\"") ||
		!containsLineToken(natOut, "nat-anchor \"com.apple.internet-sharing/*\"") {
		return errors.New("root nat ruleset missing com.apple/* or com.apple.internet-sharing/* nat-anchor")
	}
	if err := checkAnchorOrder(natOut, "rdr-anchor \"io.berth\"", []string{
		"rdr-anchor \"com.apple/*\"",
		"rdr-anchor \"com.apple.internet-sharing/*\"",
	}); err != nil {
		return fmt.Errorf("root translation ruleset: %w", err)
	}
	return nil
}

func checkAnchorOrder(ruleset, primary string, trailing []string) error {
	lines := strings.Split(ruleset, "\n")
	primaryIdx := -1
	for i, raw := range lines {
		if strings.HasPrefix(strings.TrimSpace(raw), primary) {
			primaryIdx = i
			break
		}
	}
	if primaryIdx < 0 {
		return fmt.Errorf("missing %s", primary)
	}
	for _, want := range trailing {
		foundIdx := -1
		for i, raw := range lines {
			if strings.HasPrefix(strings.TrimSpace(raw), want) {
				foundIdx = i
				break
			}
		}
		if foundIdx < 0 {
			return fmt.Errorf("missing %s", want)
		}
		if primaryIdx > foundIdx {
			return fmt.Errorf("%s appears after %s", primary, want)
		}
	}
	return nil
}

func containsLineToken(output, prefix string) bool {
	for _, raw := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(raw), prefix) {
			return true
		}
	}
	return false
}

type anchorScan struct {
	selfBlockIdx      int
	firstCIDRBlockIdx int
	hasIPv6Block      bool
	hasInboundWGDrop  bool
	hasOutboundWGDrop bool
	hasExternalWGPass bool
	preLeaseDNSIdx    int
	preLeaseDHCPIdx   int
	activeDNSIdx      int
	blockedCIDRs      map[string]bool
}

// ValidatePFAnchorRules verifies Condition (c) of PF readiness on `pfctl -a io.berth -sr`
// output (loaded with `-o none` so Darwin does not fold CIDRs into `<__automatic_0>`),
// enforcing rule ordering and active-lease IPv4 gateway DNS targeting.
func ValidatePFAnchorRules(anchorRules string, mode PFReadyMode) error {
	if strings.TrimSpace(anchorRules) == "" {
		return errors.New("io.berth anchor ruleset is empty")
	}
	scan := scanAnchorLines(strings.Split(anchorRules, "\n"))
	if err := verifyAnchorBlocks(scan); err != nil {
		return err
	}
	preLeaseOK := scan.preLeaseDNSIdx >= 0 &&
		scan.preLeaseDHCPIdx >= 0 &&
		scan.preLeaseDNSIdx < scan.selfBlockIdx &&
		scan.preLeaseDHCPIdx < scan.selfBlockIdx &&
		scan.preLeaseDNSIdx < scan.firstCIDRBlockIdx
	activeOK := scan.activeDNSIdx >= 0 &&
		scan.activeDNSIdx < scan.selfBlockIdx &&
		scan.activeDNSIdx < scan.firstCIDRBlockIdx

	if mode == PFReadyPreLeaseOnly {
		if !preLeaseOK {
			return errors.New("io.berth anchor ruleset is not in ordered pre-lease (self) DNS/DHCP mode")
		}
		if scan.hasExternalWGPass {
			return errors.New("io.berth anchor ruleset unexpectedly allows external WireGuard in pre-lease mode")
		}
		return nil
	}
	if !preLeaseOK && !activeOK {
		return errors.New("io.berth anchor ruleset missing ordered pre-lease or active-lease bridge100 DNS rules")
	}
	return nil
}

func scanAnchorLines(lines []string) anchorScan {
	s := anchorScan{
		selfBlockIdx:      -1,
		firstCIDRBlockIdx: -1,
		preLeaseDNSIdx:    -1,
		preLeaseDHCPIdx:   -1,
		activeDNSIdx:      -1,
		blockedCIDRs:      make(map[string]bool, len(staticBlockedCIDRs)),
	}
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		scanAnchorLine(&s, i, line)
	}
	return s
}

func scanAnchorLine(s *anchorScan, idx int, line string) {
	if strings.Contains(line, "block drop in quick on bridge100") {
		if strings.Contains(line, "to (self)") && s.selfBlockIdx < 0 {
			s.selfBlockIdx = idx
		}
		if strings.Contains(line, "inet6") {
			s.hasIPv6Block = true
		}
		if strings.Contains(line, "51820") && strings.Contains(line, "to any") {
			s.hasInboundWGDrop = true
		}
		for _, cidr := range staticBlockedCIDRs {
			if strings.Contains(line, cidr) {
				s.blockedCIDRs[cidr] = true
				if s.firstCIDRBlockIdx < 0 {
					s.firstCIDRBlockIdx = idx
				}
			}
		}
	}
	if strings.Contains(line, "block drop out quick on bridge100") &&
		strings.Contains(line, "! (self)") && strings.Contains(line, "51820") {
		s.hasOutboundWGDrop = true
	}
	if strings.Contains(line, "pass out quick on bridge100") && strings.Contains(line, "51820") {
		s.hasExternalWGPass = true
	}
	if isPreLeaseDNSLine(line) && s.preLeaseDNSIdx < 0 {
		s.preLeaseDNSIdx = idx
	}
	if isPreLeaseDHCPLine(line) && s.preLeaseDHCPIdx < 0 {
		s.preLeaseDHCPIdx = idx
	}
	if isActiveGatewayDNSLine(line) && s.activeDNSIdx < 0 {
		s.activeDNSIdx = idx
	}
}

func verifyAnchorBlocks(s anchorScan) error {
	if s.selfBlockIdx < 0 {
		return errors.New("io.berth anchor ruleset missing bridge100 -> (self) block rule")
	}
	if !s.hasIPv6Block {
		return errors.New("io.berth anchor ruleset missing bridge100 inet6 block rule")
	}
	if !s.hasInboundWGDrop || !s.hasOutboundWGDrop {
		return errors.New("io.berth anchor ruleset missing bridge100 UDP 51820 block rules")
	}
	for _, cidr := range staticBlockedCIDRs {
		if !s.blockedCIDRs[cidr] {
			return fmt.Errorf("io.berth anchor ruleset missing bridge100 block rule for %s", cidr)
		}
	}
	return nil
}

func isPreLeaseDNSLine(line string) bool {
	return strings.Contains(line, "pass in quick on bridge100") &&
		strings.Contains(line, "to (self)") &&
		(strings.Contains(line, "port 53") || strings.Contains(line, "port = 53") || strings.Contains(line, "port = domain"))
}

func isPreLeaseDHCPLine(line string) bool {
	hasClientPort := strings.Contains(line, "port 68") || strings.Contains(line, "port = 68") ||
		strings.Contains(line, "port bootpc") || strings.Contains(line, "port = bootpc")
	hasServerPort := strings.Contains(line, "port 67") || strings.Contains(line, "port = 67") ||
		strings.Contains(line, "port bootps") || strings.Contains(line, "port = bootps")
	return strings.Contains(line, "pass in quick on bridge100") && hasClientPort && hasServerPort
}

func isActiveGatewayDNSLine(line string) bool {
	if !strings.Contains(line, "pass in quick on bridge100") || strings.Contains(line, "to (self)") {
		return false
	}
	m := activeDNSPattern.FindStringSubmatch(line)
	if len(m) != 3 {
		return false
	}
	prefix, err := netip.ParsePrefix(m[1])
	if err != nil || !prefix.Addr().Is4() {
		return false
	}
	gw, err := netip.ParseAddr(m[2])
	if err != nil || !gw.Is4() || gw.IsUnspecified() {
		return false
	}
	return prefix.Masked().Contains(gw)
}

// CheckPFReady enforces the 3-condition Darwin PF readiness gate:
// (a) `pfctl -si` reports Status: Enabled,
// (b) active root filter (`-sr`) and nat/rdr (`-sn`) rulesets attach io.berth ahead of Apple anchors,
// (c) `pfctl -a io.berth -sr` holds the validated bridge100 isolation ruleset for mode.
func CheckPFReady(ctx context.Context, runner CmdRunner, pfctlBin string, mode PFReadyMode) error {
	if runner == nil {
		runner = OSCmdRunner{}
	}
	if pfctlBin == "" {
		pfctlBin = DefaultPFctlBin
	}
	infoRes, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-si"}})
	if err != nil {
		return fmt.Errorf("pf readiness (a) status query: %w", err)
	}
	if !isPFStatusEnabled(string(infoRes.Stdout)) {
		return errors.New("pf readiness (a): pf is not enabled (Status: Enabled missing)")
	}
	filterRes, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-sr"}})
	if err != nil {
		return fmt.Errorf("pf readiness (b) root filter query: %w", err)
	}
	natRes, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-sn"}})
	if err != nil {
		return fmt.Errorf("pf readiness (b) root nat query: %w", err)
	}
	if err := ValidateRootPFRules(string(filterRes.Stdout), string(natRes.Stdout)); err != nil {
		return fmt.Errorf("pf readiness (b): %w", err)
	}
	anchorRes, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-a", PFAnchorName, "-sr"}})
	if err != nil {
		return fmt.Errorf("pf readiness (c) anchor query: %w", err)
	}
	if err := ValidatePFAnchorRules(string(anchorRes.Stdout), mode); err != nil {
		return fmt.Errorf("pf readiness (c): %w", err)
	}
	return nil
}

func isPFStatusEnabled(infoOut string) bool {
	for _, raw := range strings.Split(infoOut, "\n") {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "Status: Enabled" || strings.HasPrefix(trimmed, "Status: Enabled ") {
			return true
		}
	}
	return false
}

// WaitPFReady polls CheckPFReady until all three conditions pass or ctx expires.
func WaitPFReady(ctx context.Context, runner CmdRunner, pfctlBin string, mode PFReadyMode, interval time.Duration) error {
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	var lastErr error
	for {
		lastErr = CheckPFReady(ctx, runner, pfctlBin, mode)
		if lastErr == nil {
			return nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("timed out waiting for pf readiness (%w): %w", ctx.Err(), lastErr)
		case <-timer.C:
		}
	}
}

// ParseExternalWGPeersFromStates parses `pfctl -ss` output and returns the sorted,
// deduplicated list of external IPv4 peer addresses participating in UDP :51820
// states, strictly excluding bridgeSubnet and any host selfIPs.
func ParseExternalWGPeersFromStates(statesOut string, bridgeSubnet netip.Prefix, selfIPs []netip.Addr) []netip.Addr {
	selfSet := make(map[netip.Addr]struct{}, len(selfIPs)+1)
	selfSet[netip.MustParseAddr("127.0.0.1")] = struct{}{}
	for _, ip := range selfIPs {
		if ip.IsValid() && ip.Is4() {
			selfSet[ip] = struct{}{}
		}
	}
	masked := bridgeSubnet.Masked()
	seen := make(map[netip.Addr]struct{})
	for _, line := range strings.Split(statesOut, "\n") {
		if !strings.Contains(line, " udp ") || !strings.Contains(line, ":51820") {
			continue
		}
		matches := ipv4PortPattern.FindAllStringSubmatch(line, -1)
		for _, m := range matches {
			ip, err := netip.ParseAddr(m[1])
			if err != nil || !ip.Is4() {
				continue
			}
			if _, isSelf := selfSet[ip]; isSelf {
				continue
			}
			if masked.IsValid() && masked.Contains(ip) {
				continue
			}
			seen[ip] = struct{}{}
		}
	}
	peers := make([]netip.Addr, 0, len(seen))
	for ip := range seen {
		peers = append(peers, ip)
	}
	slices.SortFunc(peers, func(a, b netip.Addr) int {
		return a.Compare(b)
	})
	return peers
}

// KillPFStates inspects `pfctl -ss` and executes all 4 host-pair state-kill
// tuples (peer->en0, en0->peer, peer->vm, vm->peer) for every external UDP :51820
// peer while preserving the host (self) <-> vmIP operator tunnel.
func KillPFStates(
	ctx context.Context,
	runner CmdRunner,
	pfctlBin string,
	bridgeSubnet netip.Prefix,
	vmIP netip.Addr,
	en0IPs []netip.Addr,
	selfIPs []netip.Addr,
) ([]netip.Addr, error) {
	if runner == nil {
		runner = OSCmdRunner{}
	}
	if pfctlBin == "" {
		pfctlBin = DefaultPFctlBin
	}
	res, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-ss"}})
	if err != nil {
		return nil, fmt.Errorf("list pf states: %w", err)
	}
	allSelf := make([]netip.Addr, 0, len(en0IPs)+len(selfIPs))
	allSelf = append(allSelf, en0IPs...)
	allSelf = append(allSelf, selfIPs...)
	peers := ParseExternalWGPeersFromStates(string(res.Stdout), bridgeSubnet, allSelf)

	var errs []error
	for _, peer := range peers {
		for _, en0IP := range en0IPs {
			if !en0IP.IsValid() || !en0IP.Is4() {
				continue
			}
			errs = append(errs, killPFHostPair(ctx, runner, pfctlBin, peer, en0IP))
			errs = append(errs, killPFHostPair(ctx, runner, pfctlBin, en0IP, peer))
		}
		if vmIP.IsValid() && vmIP.Is4() {
			errs = append(errs, killPFHostPair(ctx, runner, pfctlBin, peer, vmIP))
			errs = append(errs, killPFHostPair(ctx, runner, pfctlBin, vmIP, peer))
		}
	}
	return peers, errors.Join(errs...)
}

func killPFHostPair(ctx context.Context, runner CmdRunner, pfctlBin string, src, dst netip.Addr) error {
	_, err := runner.Run(ctx, CmdSpec{
		Name: pfctlBin,
		Args: []string{"-k", src.String(), "-k", dst.String()},
	})
	if err != nil {
		return fmt.Errorf("pfctl -k %s -k %s: %w", src, dst, err)
	}
	return nil
}

// PFSupervisor implements the io.berth.pf (pf-exec) reconciliation daemon.
type PFSupervisor struct {
	Paths         Paths
	Runner        CmdRunner
	Logger        *slog.Logger
	TickInterval  time.Duration
	WatchInterval time.Duration
	K8sHook       K8sReconciler

	pfEnabledHeld   bool
	pfEnableToken   string
	lastAnchor      string
	appliedK8sTuple LeaseTuple
	lastCADigest    [32]byte
	hasCADigest     bool
	lastWGEndpoint  string
}

// NewPFSupervisor creates a PFSupervisor configured with paths, runner, logger,
// and an optional WP1.2 K8sReconciler hook.
func NewPFSupervisor(paths Paths, runner CmdRunner, logger *slog.Logger, k8sHook K8sReconciler) *PFSupervisor {
	if runner == nil {
		runner = OSCmdRunner{}
	}
	return &PFSupervisor{
		Paths:        paths.withDefaults(),
		Runner:       runner,
		Logger:       defaultLogger(logger),
		TickInterval: defaultPFTickInterval,
		K8sHook:      k8sHook,
	}
}

// Run executes an initial reconciliation pass, then watches key host state files
// at a fast sub-interval (<=1s) for prompt change detection while running full
// periodic checks on TickInterval until ctx is canceled.
func (s *PFSupervisor) Run(ctx context.Context) error {
	log := defaultLogger(s.Logger).With("func", "PFSupervisor.Run")
	defer s.releasePFToken()
	if err := s.ReconcileOnce(ctx); err != nil {
		return err
	}
	interval := s.TickInterval
	if interval <= 0 {
		interval = defaultPFTickInterval
	}
	watchInterval := s.WatchInterval
	if watchInterval <= 0 {
		watchInterval = min(maxWatchPollInterval, interval)
	}
	p := s.Paths.withDefaults()
	prevSnap := captureWatchSnapshot(p)
	lastFull := time.Now()

	ticker := time.NewTicker(watchInterval)
	defer ticker.Stop()
	log.Info("pf supervisor loop started", "tick_interval", interval.String(), "watch_interval", watchInterval.String())

	for {
		select {
		case <-ctx.Done():
			log.Info("pf supervisor stopping")
			return nil
		case now := <-ticker.C:
			snap := captureWatchSnapshot(p)
			if snap == prevSnap && now.Sub(lastFull) < interval {
				continue
			}
			prevSnap = snap
			if now.Sub(lastFull) >= interval {
				lastFull = now
			}
			if err := s.ReconcileOnce(ctx); err != nil {
				log.Warn("pf reconcile tick failed", "err", err)
			}
		}
	}
}

// ReconcileOnce reads root-owned cluster-spec.json, inspects live bridge100,
// dhcpd_leases, wg.utun, ingress.open, and ip.forwarding, reconciles pf rules
// (skipping redundant anchor reloads to preserve pfctl -v counters) and host
// WireGuard peer endpoint, and invokes the benign K8s hook when ready.
func (s *PFSupervisor) ReconcileOnce(ctx context.Context) error {
	log := defaultLogger(s.Logger).With("func", "PFSupervisor.ReconcileOnce")
	p := s.Paths.withDefaults()
	spec, err := config.LoadPersisted(p.ClusterSpec)
	if err != nil {
		return fmt.Errorf("load root cluster spec: %w", err)
	}
	state, lease, err := collectHostPFState(ctx, p, s.Runner, spec)
	if err != nil {
		return err
	}
	if err := s.applyPFManaged(ctx, p, spec, state); err != nil {
		return err
	}
	if err := s.syncHostWGEndpoint(ctx, p, state.OperatorUtun, lease.VMIP); err != nil {
		log.Warn("host wireguard endpoint sync deferred", "err", err)
	}
	s.reconcileK8sIfReady(ctx, p, spec, lease)
	return nil
}

func (s *PFSupervisor) applyPFManaged(ctx context.Context, p Paths, spec *config.ClusterSpec, state PFAnchorState) error {
	pfConf := RenderPFConf(p.PFAnchor)
	if err := writeFileAtomic(p.PFConf, []byte(pfConf), 0o644); err != nil {
		return fmt.Errorf("write pf conf: %w", err)
	}
	anchorRules, err := RenderPFAnchor(spec, state)
	if err != nil {
		return fmt.Errorf("render pf anchor: %w", err)
	}
	if err := writeFileAtomic(p.PFAnchor, []byte(anchorRules), 0o644); err != nil {
		return fmt.Errorf("write pf anchor: %w", err)
	}
	if err := s.ensureSupervisorPFEnabled(ctx, p.PFctlBin); err != nil {
		return err
	}
	rootAttached := isRootPFAnchorAttached(ctx, s.Runner, p.PFctlBin)
	if !rootAttached {
		if err := loadPFRoot(ctx, s.Runner, p.PFctlBin, p.PFConf); err != nil {
			return err
		}
		s.lastAnchor = anchorRules
		return nil
	}
	// Preserve pfctl -v drop counters when root attachment and live anchor are intact
	// and rendered anchor bytes are unchanged; self-heal if flushed out of band.
	if s.lastAnchor == anchorRules && isLivePFAnchorValid(ctx, s.Runner, p.PFctlBin) {
		return nil
	}
	if err := loadPFAnchor(ctx, s.Runner, p.PFctlBin, p.PFAnchor); err != nil {
		return err
	}
	s.lastAnchor = anchorRules
	return nil
}

func (s *PFSupervisor) ensureSupervisorPFEnabled(ctx context.Context, pfctlBin string) error {
	if !s.pfEnabledHeld {
		res, err := s.Runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-E"}})
		if err != nil {
			return fmt.Errorf("acquire pf enable reference token: %w", err)
		}
		s.pfEnableToken = parsePFEnableToken(res)
		s.pfEnabledHeld = true
		return nil
	}
	infoRes, err := s.Runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-si"}})
	if err != nil {
		return fmt.Errorf("query pf status: %w", err)
	}
	if isPFStatusEnabled(string(infoRes.Stdout)) {
		return nil
	}
	res, err := s.Runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-E"}})
	if err != nil {
		return fmt.Errorf("re-enable pf: %w", err)
	}
	s.pfEnableToken = parsePFEnableToken(res)
	return nil
}

func (s *PFSupervisor) releasePFToken() {
	if s.pfEnableToken == "" {
		return
	}
	p := s.Paths.withDefaults()
	relCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = s.Runner.Run(relCtx, CmdSpec{Name: p.PFctlBin, Args: []string{"-X", s.pfEnableToken}})
	s.pfEnableToken = ""
	s.pfEnabledHeld = false
}

func parsePFEnableToken(res CmdResult) string {
	combined := string(res.Stdout) + "\n" + string(res.Stderr)
	m := pfTokenPattern.FindStringSubmatch(combined)
	if len(m) != 2 {
		return ""
	}
	return m[1]
}

func isLivePFAnchorValid(ctx context.Context, runner CmdRunner, pfctlBin string) bool {
	res, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-a", PFAnchorName, "-sr"}})
	if err != nil {
		return false
	}
	return ValidatePFAnchorRules(string(res.Stdout), PFReadyAny) == nil
}

func collectHostPFState(ctx context.Context, p Paths, runner CmdRunner, spec *config.ClusterSpec) (PFAnchorState, LeaseTuple, error) {
	state := PFAnchorState{
		IngressOpen:   fileExists(p.IngressOpen),
		IPForwarding:  queryIPForwarding(ctx, runner, p.SysctlBin),
		ExternalIface: p.ExternalIface,
	}
	if utun, ok := readPublishedUtun(p.WGUtun); ok {
		state.OperatorUtun = utun
	}
	bridge, err := InspectBridge100(ctx, runner, p.IfconfigBin)
	if errors.Is(err, ErrBridgeNotFound) {
		return state, LeaseTuple{}, nil
	}
	if err != nil {
		return PFAnchorState{}, LeaseTuple{}, err
	}
	leaseData, err := readRegularFile(p.DHCPDLeases, maxSmallFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return state, LeaseTuple{}, nil
		}
		return PFAnchorState{}, LeaseTuple{}, fmt.Errorf("read dhcpd_leases: %w", err)
	}
	leases, err := ParseDHCPDLeases(bytes.NewReader(leaseData))
	if err != nil {
		return PFAnchorState{}, LeaseTuple{}, err
	}
	vmLease, found, err := ResolveVMLease(leases, spec.VM.MACAddress, bridge.Subnet)
	if err != nil {
		return PFAnchorState{}, LeaseTuple{}, err
	}
	if !found {
		return state, LeaseTuple{}, nil
	}
	state.BridgeSubnet = bridge.Subnet
	state.VMNetGateway = bridge.Gateway
	state.VMIP = vmLease.IP
	lease := LeaseTuple{
		BridgeSubnet: bridge.Subnet,
		VMNetGateway: bridge.Gateway,
		VMIP:         vmLease.IP,
	}
	return state, lease, nil
}

func applyPFConfigAndAnchor(ctx context.Context, p Paths, runner CmdRunner, spec *config.ClusterSpec, state PFAnchorState) error {
	pfConf := RenderPFConf(p.PFAnchor)
	if err := writeFileAtomic(p.PFConf, []byte(pfConf), 0o644); err != nil {
		return fmt.Errorf("write pf conf: %w", err)
	}
	anchorRules, err := RenderPFAnchor(spec, state)
	if err != nil {
		return fmt.Errorf("render pf anchor: %w", err)
	}
	if err := writeFileAtomic(p.PFAnchor, []byte(anchorRules), 0o644); err != nil {
		return fmt.Errorf("write pf anchor: %w", err)
	}
	if err := ensurePFEnabled(ctx, runner, p.PFctlBin); err != nil {
		return err
	}
	if !isRootPFAnchorAttached(ctx, runner, p.PFctlBin) {
		return loadPFRoot(ctx, runner, p.PFctlBin, p.PFConf)
	}
	return loadPFAnchor(ctx, runner, p.PFctlBin, p.PFAnchor)
}

func loadPFRoot(ctx context.Context, runner CmdRunner, pfctlBin, pfConf string) error {
	if _, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-o", "none", "-nf", pfConf}}); err != nil {
		return fmt.Errorf("validate pf conf: %w", err)
	}
	if _, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-o", "none", "-f", pfConf}}); err != nil {
		return fmt.Errorf("load pf conf: %w", err)
	}
	return nil
}

func loadPFAnchor(ctx context.Context, runner CmdRunner, pfctlBin, pfAnchor string) error {
	if _, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-o", "none", "-nf", pfAnchor}}); err != nil {
		return fmt.Errorf("validate pf anchor: %w", err)
	}
	if _, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-o", "none", "-a", PFAnchorName, "-f", pfAnchor}}); err != nil {
		return fmt.Errorf("reload pf anchor: %w", err)
	}
	return nil
}

func ensurePFEnabled(ctx context.Context, runner CmdRunner, pfctlBin string) error {
	infoRes, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-si"}})
	if err != nil {
		return fmt.Errorf("query pf status: %w", err)
	}
	if isPFStatusEnabled(string(infoRes.Stdout)) {
		return nil
	}
	if _, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-E"}}); err != nil {
		return fmt.Errorf("enable pf: %w", err)
	}
	return nil
}

func isRootPFAnchorAttached(ctx context.Context, runner CmdRunner, pfctlBin string) bool {
	filterRes, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-sr"}})
	if err != nil {
		return false
	}
	natRes, err := runner.Run(ctx, CmdSpec{Name: pfctlBin, Args: []string{"-sn"}})
	if err != nil {
		return false
	}
	return ValidateRootPFRules(string(filterRes.Stdout), string(natRes.Stdout)) == nil
}

func (s *PFSupervisor) syncHostWGEndpoint(ctx context.Context, p Paths, utun string, vmIP netip.Addr) error {
	if utun == "" || !vmIP.IsValid() {
		return nil
	}
	keyData, err := readCustodyFile(p.GuestWGPublicKey, 1024, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read guest wg public key: %w", err)
	}
	guestPub := strings.TrimSpace(string(keyData))
	if err := ValidateWGKey(guestPub); err != nil {
		return fmt.Errorf("invalid guest wg public key: %w", err)
	}
	endpoint := fmt.Sprintf("%s:%d", vmIP, WireGuardPort)
	var utunGen int64
	if info, statErr := os.Lstat(p.WGUtun); statErr == nil {
		utunGen = info.ModTime().UnixNano()
	}
	marker := utun + "|" + strconv.FormatInt(utunGen, 10) + "|" + guestPub + "|" + endpoint
	if s.lastWGEndpoint == marker {
		return nil
	}
	_, err = s.Runner.Run(ctx, CmdSpec{
		Name: p.WGBin,
		Args: []string{"set", utun, "peer", guestPub, "endpoint", endpoint},
	})
	if err != nil {
		return fmt.Errorf("wg set endpoint %s on %s: %w", endpoint, utun, err)
	}
	s.lastWGEndpoint = marker
	return nil
}

func (s *PFSupervisor) reconcileK8sIfReady(ctx context.Context, p Paths, spec *config.ClusterSpec, lease LeaseTuple) {
	log := defaultLogger(s.Logger).With("func", "PFSupervisor.reconcileK8sIfReady")
	caPEM, err := readCustodyFile(p.K8sAPICA, maxCAPEMBytes, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.Debug("k8s-api-ca.pem absent; waiting for cluster bootstrap")
			return
		}
		log.Warn("failed to read k8s-api-ca.pem", "err", err)
		return
	}
	digest := sha256.Sum256(caPEM)
	if !s.hasCADigest || s.lastCADigest != digest {
		s.appliedK8sTuple = LeaseTuple{}
		s.lastCADigest = digest
		s.hasCADigest = true
	}
	if !lease.IsComplete() || s.appliedK8sTuple == lease || s.K8sHook == nil {
		return
	}
	// Invalidate applied tuple before mutating so partial failures always retry.
	s.appliedK8sTuple = LeaseTuple{}
	if err := s.K8sHook.ReconcileLease(ctx, spec, lease, caPEM); err != nil {
		log.Warn("k8s lease reconciliation deferred for retry", "err", err)
		return
	}
	s.appliedK8sTuple = lease
}

func captureWatchSnapshot(p Paths) string {
	var b strings.Builder
	for _, path := range []string{p.DHCPDLeases, p.WGUtun, p.IngressOpen, p.ClusterSpec} {
		info, err := os.Lstat(path)
		if err != nil {
			b.WriteString("0|")
			continue
		}
		fmt.Fprintf(&b, "1:%d:%d|", info.Size(), info.ModTime().UnixNano())
	}
	return b.String()
}

func queryIPForwarding(ctx context.Context, runner CmdRunner, sysctlBin string) bool {
	if sysctlBin == "" {
		sysctlBin = DefaultSysctlBin
	}
	res, err := runner.Run(ctx, CmdSpec{
		Name: sysctlBin,
		Args: []string{"-n", "net.inet.ip.forwarding"},
	})
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(res.Stdout)) == "1"
}

func readPublishedUtun(path string) (string, bool) {
	data, err := readCustodyFile(path, 64, false)
	if err != nil {
		return "", false
	}
	name := strings.TrimSpace(string(data))
	if ValidateUtunName(name) != nil {
		return "", false
	}
	return name, true
}
