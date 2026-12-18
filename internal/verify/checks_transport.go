package verify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/transport"
)

const (
	nameVN1  = "Darwin pf 3-condition readiness and fail-closed state"
	nameVN1c = "Guest nftables 4-chain policy drop and WireGuard-only sshd"
	nameVN1d = "Guest WireGuard peer parity and closed-ingress isolation"
	nameVN5  = "Guest maintenance window, lease sync, and sysctl safety"

	guestMaintHelper = "/usr/local/libexec/berth-maint"
)

var requiredGuestSysctls = []struct {
	key  string
	want string
}{
	{key: "net.ipv6.conf.all.disable_ipv6", want: "1"},
	{key: "net.ipv6.conf.default.disable_ipv6", want: "1"},
	{key: "net.ipv6.conf.eth0.disable_ipv6", want: "1"},
	{key: "net.ipv6.conf.all.accept_ra", want: "0"},
	{key: "net.ipv6.conf.default.accept_ra", want: "0"},
	{key: "vm.panic_on_oom", want: "0"},
	{key: "vm.overcommit_memory", want: "1"},
	{key: "kernel.panic", want: "10"},
	{key: "kernel.panic_on_oops", want: "1"},
	{key: "kernel.keys.root_maxkeys", want: "1000000"},
	{key: "kernel.keys.root_maxbytes", want: "25000000"},
	{key: "kernel.apparmor_restrict_unprivileged_userns", want: "1"},
	{key: "net.ipv4.ip_forward", want: "1"},
	{key: "net.ipv4.conf.all.rp_filter", want: "0"},
	{key: "net.ipv4.conf.default.rp_filter", want: "0"},
	{key: "net.ipv4.conf.wg0.rp_filter", want: "1"},
	{key: "net.ipv4.conf.eth0.rp_filter", want: "1"},
}

func (v *Verifier) checkVN1(ctx context.Context) CheckResult {
	p := v.transportPaths()
	runner := v.runner()
	if err := transport.CheckPFReady(ctx, runner, p.PFctlBin, transport.PFReadyAny); err != nil {
		return failResult(GateVN1, nameVN1, err)
	}
	ingressOpen, err := v.isIngressOpen(p.IngressOpen)
	if err != nil {
		return failResult(GateVN1, nameVN1, err)
	}
	srRes, err := runner.Run(ctx, transport.CmdSpec{Name: p.PFctlBin, Args: []string{"-a", transport.PFAnchorName, "-sr"}})
	if err != nil {
		return failResult(GateVN1, nameVN1, fmt.Errorf("query io.berth filter rules: %w", err))
	}
	snRes, err := runner.Run(ctx, transport.CmdSpec{Name: p.PFctlBin, Args: []string{"-a", transport.PFAnchorName, "-sn"}})
	if err != nil {
		return failResult(GateVN1, nameVN1, fmt.Errorf("query io.berth nat rules: %w", err))
	}
	if err := v.verifyPFIngressParity(ctx, p, ingressOpen, string(srRes.Stdout), string(snRes.Stdout)); err != nil {
		return failResult(GateVN1, nameVN1, err)
	}
	stateLabel := "closed"
	if ingressOpen {
		stateLabel = "open"
	}
	return passResult(GateVN1, nameVN1, "pf 3-condition ready; ingress state "+stateLabel+" matches effective pf rules")
}

func (v *Verifier) verifyPFIngressParity(ctx context.Context, p transport.Paths, ingressOpen bool, filterRules, natRules string) error {
	hasFilter := hasExternalWGFilterPass(filterRules)
	hasRdr := hasExternalWGRdrPass(natRules)
	if !ingressOpen {
		if hasFilter || hasRdr {
			return fmt.Errorf("ingress.open is absent but pf exposes external WireGuard (filter=%t, rdr=%t)", hasFilter, hasRdr)
		}
		return nil
	}
	fwdRes, err := v.runner().Run(ctx, transport.CmdSpec{
		Name: p.SysctlBin,
		Args: []string{"-n", "net.inet.ip.forwarding"},
	})
	if err != nil {
		return fmt.Errorf("query net.inet.ip.forwarding: %w", err)
	}
	if strings.TrimSpace(string(fwdRes.Stdout)) != "1" {
		return errors.New("ingress.open is present but net.inet.ip.forwarding != 1")
	}
	if !hasFilter || !hasRdr {
		return fmt.Errorf("ingress.open is present but pf missing external WireGuard rules (filter=%t, rdr=%t)", hasFilter, hasRdr)
	}
	return nil
}

func hasExternalWGFilterPass(rules string) bool {
	for _, line := range strings.Split(rules, "\n") {
		if strings.Contains(line, "pass out quick on bridge100") && strings.Contains(line, "51820") {
			return true
		}
	}
	return false
}

func hasExternalWGRdrPass(rules string) bool {
	for _, line := range strings.Split(rules, "\n") {
		if strings.Contains(line, "rdr pass") && strings.Contains(line, "51820") {
			return true
		}
	}
	return false
}

func (v *Verifier) isIngressOpen(path string) (bool, error) {
	info, err := v.stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat ingress.open %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("ingress.open %q must be a regular file", path)
	}
	return true, nil
}

func (v *Verifier) guestSSHClient() (*config.ClusterSpec, string, *transport.SSHClient, error) {
	p := v.transportPaths()
	spec, err := v.loadClusterSpec(p.ClusterSpec)
	if err != nil {
		return nil, "", nil, err
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return nil, "", nil, err
	}
	sshClient, err := transport.NewSSHClient(p, guestVPN, v.runner())
	if err != nil {
		return nil, "", nil, err
	}
	return spec, guestVPN.String(), sshClient, nil
}

func (v *Verifier) checkVN1c(ctx context.Context) CheckResult {
	_, guestVPN, sshClient, err := v.guestSSHClient()
	if err != nil {
		return failResult(GateVN1c, nameVN1c, err)
	}
	nftRes, err := sshClient.Run(ctx, nil, "sudo", "-n", guestMaintHelper, "nft-list")
	if err != nil {
		return failResult(GateVN1c, nameVN1c, fmt.Errorf("inspect guest nftables: %w", err))
	}
	if err := validateGuestNFTTable(string(nftRes.Stdout)); err != nil {
		return failResult(GateVN1c, nameVN1c, err)
	}
	ssRes, err := sshClient.Run(ctx, nil, "sudo", "-n", guestMaintHelper, "ss-tlnp")
	if err != nil {
		return failResult(GateVN1c, nameVN1c, fmt.Errorf("inspect guest TCP listeners: %w", err))
	}
	if err := validateGuestSSHDListeners(string(ssRes.Stdout), guestVPN); err != nil {
		return failResult(GateVN1c, nameVN1c, err)
	}
	return passResult(GateVN1c, nameVN1c, "guest nftables 4-chain policy drop and sshd "+guestVPN+":22 only verified")
}

func validateGuestNFTTable(output string) error {
	if !strings.Contains(output, "table inet berth") {
		return errors.New("guest nftables missing table inet berth")
	}
	blocks := parseNFTNamedBlocks(output)
	for _, setName := range []string{"maint_dns_uids", "maint_root_tcp", "maint_apt_tcp"} {
		body, ok := blocks["set "+setName]
		if !ok {
			return fmt.Errorf("guest nftables missing timeout set %q", setName)
		}
		if !strings.Contains(body, "flags timeout") {
			return fmt.Errorf("guest nftables set %q missing flags timeout", setName)
		}
	}
	if err := validateGuestPreroutingChain(blocks["chain prerouting"]); err != nil {
		return err
	}
	for _, chainName := range []string{"input", "forward", "output"} {
		body, ok := blocks["chain "+chainName]
		if !ok {
			return fmt.Errorf("guest nftables missing chain %q", chainName)
		}
		if !chainHasHookDropPolicy(body, chainName) {
			return fmt.Errorf("guest nftables chain %q does not enforce policy drop", chainName)
		}
	}
	return validateGuestOutputChain(blocks["chain output"])
}

func validateGuestPreroutingChain(body string) error {
	if body == "" {
		return errors.New("guest nftables missing chain prerouting")
	}
	if !strings.Contains(body, "type filter hook prerouting") {
		return errors.New("guest nftables chain prerouting missing prerouting hook declaration")
	}
	var hasSrcDrop, hasDstDrop bool
	for _, line := range strings.Split(body, "\n") {
		if !strings.Contains(line, `iifname "eth0"`) || !strings.Contains(line, "drop") {
			continue
		}
		if strings.Contains(line, "ip saddr") {
			hasSrcDrop = true
		}
		if strings.Contains(line, "ip daddr") {
			hasDstDrop = true
		}
	}
	if !hasSrcDrop || !hasDstDrop {
		return fmt.Errorf("guest nftables chain prerouting missing eth0 raw drop rules (saddr=%t, daddr=%t)", hasSrcDrop, hasDstDrop)
	}
	return nil
}

func chainHasHookDropPolicy(body, hookName string) bool {
	wantHook := "type filter hook " + hookName
	for _, rawLine := range strings.Split(body, "\n") {
		if strings.Contains(rawLine, wantHook) && strings.Contains(rawLine, "policy drop;") {
			return true
		}
	}
	return false
}

type outputChainPositions struct {
	ctIdx        int
	chronyDNSIdx int
	maintDNSIdx  int
	maintRootIdx int
	maintAptIdx  int
	dropDNSIdx   int
	dropHTTPIdx  int
	hasChronyNTP bool
}

func stripNFTCounter(line string) string {
	before, after, ok := strings.Cut(line, " counter ")
	if !ok {
		return line
	}
	fields := strings.Fields(after)
	if len(fields) == 0 {
		return before
	}
	// Strip live packet/byte counters while retaining the trailing verdict (accept/drop).
	return before + " " + fields[len(fields)-1]
}

func matchesDNSPort(clean string) bool {
	return strings.Contains(clean, "dport 53") || strings.Contains(clean, "dport domain")
}

func matchesHTTPPorts(clean string) bool {
	return strings.Contains(clean, "dport { 80, 443 }") || strings.Contains(clean, "dport { http, https }")
}

func matchesNTPPort(clean string) bool {
	return strings.Contains(clean, "dport 123") || strings.Contains(clean, "dport ntp")
}

func scanOutputChainPositions(outputChain string) outputChainPositions {
	pos := outputChainPositions{
		ctIdx:        -1,
		chronyDNSIdx: -1,
		maintDNSIdx:  -1,
		maintRootIdx: -1,
		maintAptIdx:  -1,
		dropDNSIdx:   -1,
		dropHTTPIdx:  -1,
	}
	for i, line := range strings.Split(outputChain, "\n") {
		clean := stripNFTCounter(line)
		if pos.ctIdx < 0 && strings.Contains(clean, "ct state established,related accept") {
			pos.ctIdx = i
		}
		if strings.Contains(clean, `meta skuid "_chrony"`) && strings.Contains(clean, "accept") {
			if pos.chronyDNSIdx < 0 && matchesDNSPort(clean) {
				pos.chronyDNSIdx = i
			}
			if matchesNTPPort(clean) {
				pos.hasChronyNTP = true
			}
		}
		if pos.maintDNSIdx < 0 && strings.Contains(clean, "@maint_dns_uids") && matchesDNSPort(clean) && strings.Contains(clean, "accept") {
			pos.maintDNSIdx = i
		}
		if pos.maintRootIdx < 0 && strings.Contains(clean, "@maint_root_tcp") && strings.Contains(clean, "accept") {
			pos.maintRootIdx = i
		}
		if pos.maintAptIdx < 0 && strings.Contains(clean, "@maint_apt_tcp") && strings.Contains(clean, "accept") {
			pos.maintAptIdx = i
		}
		if strings.Contains(clean, `oifname "eth0"`) && strings.Contains(clean, "drop") {
			if pos.dropDNSIdx < 0 && matchesDNSPort(clean) {
				pos.dropDNSIdx = i
			}
			if pos.dropHTTPIdx < 0 && matchesHTTPPorts(clean) {
				pos.dropHTTPIdx = i
			}
		}
	}
	return pos
}

func validateGuestOutputChain(outputChain string) error {
	pos := scanOutputChainPositions(outputChain)
	if pos.chronyDNSIdx < 0 || !pos.hasChronyNTP {
		return fmt.Errorf("guest nftables output chain missing named _chrony allow rules (dns=%t, ntp=%t)", pos.chronyDNSIdx >= 0, pos.hasChronyNTP)
	}
	if pos.ctIdx < 0 {
		return errors.New("guest nftables output chain missing ct state established,related accept rule")
	}
	preCT := []struct {
		name string
		idx  int
	}{
		{name: "_chrony DNS allow", idx: pos.chronyDNSIdx},
		{name: "@maint_dns_uids allow", idx: pos.maintDNSIdx},
		{name: "@maint_root_tcp allow", idx: pos.maintRootIdx},
		{name: "@maint_apt_tcp allow", idx: pos.maintAptIdx},
		{name: "eth0 DNS drop", idx: pos.dropDNSIdx},
		{name: "eth0 HTTP(S) drop", idx: pos.dropHTTPIdx},
	}
	for _, rule := range preCT {
		if rule.idx < 0 {
			return fmt.Errorf("guest nftables output chain missing %s rule", rule.name)
		}
		if rule.idx >= pos.ctIdx {
			return fmt.Errorf("guest nftables output chain places %s rule after ct state established,related", rule.name)
		}
	}
	return nil
}

func parseNFTNamedBlocks(output string) map[string]string {
	blocks := make(map[string]string)
	var curName string
	var curBody strings.Builder
	depth := 0
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if curName == "" {
			if name := extractNFTBlockHeader(line); name != "" {
				curName = name
				curBody.Reset()
				depth = strings.Count(line, "{") - strings.Count(line, "}")
				curBody.WriteString(line)
				curBody.WriteByte('\n')
				if depth <= 0 {
					blocks[curName] = curBody.String()
					curName = ""
				}
			}
			continue
		}
		curBody.WriteString(line)
		curBody.WriteByte('\n')
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth <= 0 {
			blocks[curName] = curBody.String()
			curName = ""
		}
	}
	return blocks
}

func extractNFTBlockHeader(line string) string {
	fields := strings.Fields(line)
	if len(fields) < 3 || !strings.Contains(line, "{") {
		return ""
	}
	if fields[0] == "chain" || fields[0] == "set" {
		return fields[0] + " " + fields[1]
	}
	return ""
}

func validateGuestSSHDListeners(ssOut, guestVPN string) error {
	wantAddr := guestVPN + ":22"
	foundExpected := false
	for _, rawLine := range strings.Split(ssOut, "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) < 5 || fields[0] != "LISTEN" {
			continue
		}
		localAddr := fields[3]
		isPort22 := strings.HasSuffix(localAddr, ":22")
		isSSHD := strings.Contains(rawLine, `"sshd"`)
		if !isPort22 && !isSSHD {
			continue
		}
		if localAddr != wantAddr {
			return fmt.Errorf("sshd/port-22 listener on disallowed address %q (want only %s)", localAddr, wantAddr)
		}
		if !isSSHD {
			return fmt.Errorf("non-sshd process bound to %s", localAddr)
		}
		foundExpected = true
	}
	if !foundExpected {
		return fmt.Errorf("sshd listener on %s not found", wantAddr)
	}
	return nil
}

func (v *Verifier) checkVN1d(ctx context.Context) CheckResult {
	p := v.transportPaths()
	spec, _, sshClient, err := v.guestSSHClient()
	if err != nil {
		return failResult(GateVN1d, nameVN1d, err)
	}
	hostPub, err := v.resolveHostWGPubKey(ctx, p)
	if err != nil {
		return failResult(GateVN1d, nameVN1d, err)
	}
	ingressOpen, err := v.isIngressOpen(p.IngressOpen)
	if err != nil {
		return failResult(GateVN1d, nameVN1d, err)
	}
	expected, err := transport.ExpectedWGPeers(spec, hostPub, ingressOpen)
	if err != nil {
		return failResult(GateVN1d, nameVN1d, err)
	}
	res, err := sshClient.Run(ctx, nil, "sudo", "-n", guestMaintHelper, "wg-dump")
	if err != nil {
		return failResult(GateVN1d, nameVN1d, fmt.Errorf("query guest wg0 dump: %w", err))
	}
	dump, err := transport.ParseWGDump(string(res.Stdout))
	if err != nil {
		return failResult(GateVN1d, nameVN1d, fmt.Errorf("parse guest wg0 dump: %w", err))
	}
	if dump.ListenPort != transport.WireGuardPort {
		return failResult(GateVN1d, nameVN1d, fmt.Errorf("guest wg0 listen port %d != %d", dump.ListenPort, transport.WireGuardPort))
	}
	if err := transport.VerifyWGDump(dump, expected); err != nil {
		return failResult(GateVN1d, nameVN1d, err)
	}
	return passResult(GateVN1d, nameVN1d, fmt.Sprintf("guest wg0 peer parity verified (ingress_open=%t, peers=%d)", ingressOpen, len(dump.Peers)))
}

func (v *Verifier) resolveHostWGPubKey(ctx context.Context, p transport.Paths) (string, error) {
	if data, err := v.readFile(p.HostWGPublicKey); err == nil {
		pub := strings.TrimSpace(string(data))
		if err := transport.ValidateWGKey(pub); err != nil {
			return "", fmt.Errorf("invalid host wg public key: %w", err)
		}
		return pub, nil
	}
	privData, err := v.readFile(p.HostWGPrivateKey)
	if err != nil {
		return "", fmt.Errorf("read host wg key: %w", err)
	}
	priv := strings.TrimSpace(string(privData))
	if err := transport.ValidateWGKey(priv); err != nil {
		return "", fmt.Errorf("invalid host wg private key: %w", err)
	}
	res, err := v.runner().Run(ctx, transport.CmdSpec{
		Name:  p.WGBin,
		Args:  []string{"pubkey"},
		Stdin: strings.NewReader(priv + "\n"),
	})
	if err != nil {
		return "", fmt.Errorf("derive host wg public key: %w", err)
	}
	pub := strings.TrimSpace(string(res.Stdout))
	if err := transport.ValidateWGKey(pub); err != nil {
		return "", fmt.Errorf("derived host wg public key invalid: %w", err)
	}
	return pub, nil
}

func (v *Verifier) checkVN5(ctx context.Context) CheckResult {
	spec, _, sshClient, err := v.guestSSHClient()
	if err != nil {
		return failResult(GateVN5, nameVN5, err)
	}
	unitRes, err := sshClient.Run(ctx, nil,
		"systemctl", "show", "-p", "Id,LoadState,ActiveState,UnitFileState",
		"berth-net-sync-boot.service", "berth-net-sync.path", "berth-maint-close.timer",
	)
	if err != nil {
		return failResult(GateVN5, nameVN5, fmt.Errorf("query guest systemd units: %w", err))
	}
	if err := validateGuestSyncAndMaintUnits(string(unitRes.Stdout)); err != nil {
		return failResult(GateVN5, nameVN5, err)
	}
	maintRes, err := sshClient.Run(ctx, nil, "cat", "/run/berth/maint-sets.nft")
	if err != nil {
		return failResult(GateVN5, nameVN5, fmt.Errorf("read guest /run/berth/maint-sets.nft: %w", err))
	}
	if err := validateCleanMaintSets(string(maintRes.Stdout)); err != nil {
		return failResult(GateVN5, nameVN5, err)
	}
	sysctlArgs := make([]string, 0, 1+len(requiredGuestSysctls))
	sysctlArgs = append(sysctlArgs, "/usr/sbin/sysctl")
	for _, s := range requiredGuestSysctls {
		sysctlArgs = append(sysctlArgs, s.key)
	}
	sysctlRes, err := sshClient.Run(ctx, nil, sysctlArgs...)
	if err != nil {
		return failResult(GateVN5, nameVN5, fmt.Errorf("query guest sysctls: %w", err))
	}
	if err := validateGuestSysctls(string(sysctlRes.Stdout)); err != nil {
		return failResult(GateVN5, nameVN5, err)
	}
	macRes, err := sshClient.Run(ctx, nil, "cat", "/sys/class/net/eth0/address")
	if err != nil {
		return failResult(GateVN5, nameVN5, fmt.Errorf("read guest eth0 MAC address: %w", err))
	}
	if err := validateGuestEth0MAC(string(macRes.Stdout), spec.VM.MACAddress); err != nil {
		return failResult(GateVN5, nameVN5, err)
	}
	return passResult(GateVN5, nameVN5, "lease-sync units active, maint-sets.nft closed, sysctls and eth0 MAC verified")
}

func validateGuestEth0MAC(rawGuestMAC, specMAC string) error {
	want, err := transport.NormalizeBootpdMAC(specMAC)
	if err != nil {
		return fmt.Errorf("normalize spec VM MAC %q: %w", specMAC, err)
	}
	got, err := transport.NormalizeBootpdMAC(strings.TrimSpace(rawGuestMAC))
	if err != nil {
		return fmt.Errorf("parse guest eth0 MAC %q: %w", strings.TrimSpace(rawGuestMAC), err)
	}
	if got != want {
		return fmt.Errorf("guest eth0 MAC %q != spec VM MAC %q", got, want)
	}
	return nil
}

func validateGuestSyncAndMaintUnits(output string) error {
	units := parseSystemctlShowBlocks(output)
	for _, activeUnit := range []string{"berth-net-sync-boot.service", "berth-net-sync.path"} {
		props, ok := units[activeUnit]
		if !ok {
			return fmt.Errorf("missing systemd unit status for %s", activeUnit)
		}
		if props["LoadState"] != "loaded" {
			return fmt.Errorf("unit %s LoadState=%q, want loaded", activeUnit, props["LoadState"])
		}
		if props["ActiveState"] != "active" {
			return fmt.Errorf("unit %s ActiveState=%q, want active", activeUnit, props["ActiveState"])
		}
	}
	timerProps, ok := units["berth-maint-close.timer"]
	if !ok {
		return errors.New("missing systemd unit status for berth-maint-close.timer")
	}
	if timerProps["LoadState"] != "loaded" {
		return fmt.Errorf("unit berth-maint-close.timer LoadState=%q, want loaded", timerProps["LoadState"])
	}
	if timerProps["ActiveState"] != "inactive" {
		return fmt.Errorf("unit berth-maint-close.timer ActiveState=%q, want inactive outside maintenance window", timerProps["ActiveState"])
	}
	return nil
}

func parseSystemctlShowBlocks(output string) map[string]map[string]string {
	units := make(map[string]map[string]string)
	cur := make(map[string]string)
	flush := func() {
		if id := cur["Id"]; id != "" {
			units[id] = cur
		}
		cur = make(map[string]string)
	}
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			flush()
			continue
		}
		k, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		cur[k] = val
	}
	flush()
	return units
}

func validateCleanMaintSets(content string) error {
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return fmt.Errorf("/run/berth/maint-sets.nft has unexpected active maintenance entry %q", line)
	}
	return nil
}

func validateGuestSysctls(output string) error {
	got := make(map[string]string, len(requiredGuestSysctls))
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		k, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		got[strings.TrimSpace(k)] = strings.TrimSpace(val)
	}
	for _, req := range requiredGuestSysctls {
		actual, ok := got[req.key]
		if !ok {
			return fmt.Errorf("guest sysctl %s missing from output", req.key)
		}
		if actual != req.want {
			return fmt.Errorf("guest sysctl %s=%q, want %q", req.key, actual, req.want)
		}
	}
	return nil
}
