package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"berth.io/berth/internal/config"
)

// GuestKeys supplies runtime WireGuard keys and optional overrides required to
// render the complete deterministic guest artifact bundle.
type GuestKeys struct {
	GuestWGPrivateKey   string
	HostWGPublicKey     string
	IngressOpen         bool
	CiliumMarkMask      string
	CiliumToProxyMark   string
	CiliumFromProxyMark string
	TestPeerOffset      uint32
}

// RenderGuestBundle generates the complete deterministic set of guest
// networking, firewall, systemd, SSH, sudoers, and root-owned helper artifacts.
func RenderGuestBundle(spec *config.ClusterSpec, keys GuestKeys) ([]GuestArtifact, error) {
	if spec == nil {
		return nil, errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("invalid cluster spec: %w", err)
	}
	wgConf, err := RenderGuestWGConf(spec, keys.GuestWGPrivateKey, keys.HostWGPublicKey, keys.IngressOpen)
	if err != nil {
		return nil, fmt.Errorf("render guest wg0.conf: %w", err)
	}
	nftConf, err := RenderGuestNFTables(spec, keys)
	if err != nil {
		return nil, fmt.Errorf("render guest nftables.conf: %w", err)
	}
	sshdConf, err := RenderGuestSSHDConfig(spec)
	if err != nil {
		return nil, fmt.Errorf("render guest sshd config: %w", err)
	}
	maintScript, err := renderBerthMaintScript(spec)
	if err != nil {
		return nil, fmt.Errorf("render berth-maint: %w", err)
	}

	artifacts := []GuestArtifact{
		{Path: "/etc/wireguard/wg0.conf", Mode: 0o600, Content: wgConf},
		{Path: "/etc/ssh/sshd_config.d/90-berth.conf", Mode: 0o644, Content: sshdConf},
		{Path: "/etc/systemd/system/ssh.service.d/10-berth-wg.conf", Mode: 0o644, Content: renderSSHSystemdDropIn()},
		{Path: "/etc/tmpfiles.d/berth.conf", Mode: 0o644, Content: RenderGuestTmpfiles()},
		{Path: "/etc/nftables.conf", Mode: 0o644, Content: nftConf},
		{Path: "/etc/systemd/system/nftables.service.d/10-berth.conf", Mode: 0o644, Content: renderNFTablesDropIn()},
		{Path: "/etc/systemd/system/systemd-networkd.service.d/10-berth-nft.conf", Mode: 0o644, Content: renderRequiresNFTDropIn()},
		{Path: "/etc/systemd/system/wg-quick@wg0.service.d/10-berth.conf", Mode: 0o644, Content: renderWGQuickDropIn()},
		{Path: "/etc/systemd/system/k3s.service.d/10-berth.conf", Mode: 0o644, Content: renderK3sDropIn()},
		{Path: "/etc/systemd/system/berth-net-sync-boot.service", Mode: 0o644, Content: renderNetSyncBootUnit()},
		{Path: "/etc/systemd/system/berth-net-sync.path", Mode: 0o644, Content: renderNetSyncPathUnit()},
		{Path: "/etc/systemd/system/berth-net-sync.service", Mode: 0o644, Content: renderNetSyncRuntimeUnit()},
		{Path: "/etc/systemd/system/berth-maint-close.service", Mode: 0o644, Content: renderMaintCloseService()},
		{Path: "/etc/systemd/system/berth-maint-close.timer", Mode: 0o644, Content: renderMaintCloseTimer()},
		{Path: "/etc/systemd/system/berth-maint-apt.service", Mode: 0o644, Content: renderMaintAptService()},
		{Path: "/usr/local/libexec/berth-nft-reload", Mode: 0o755, Content: renderNFTReloadScript()},
		{Path: "/usr/local/libexec/berth-net-sync", Mode: 0o755, Content: renderNetSyncScript()},
		{Path: "/usr/local/libexec/berth-maint", Mode: 0o755, Content: maintScript},
		{Path: "/usr/local/libexec/berth-image-import", Mode: 0o755, Content: renderImageImportScript()},
		{Path: "/etc/sudoers.d/berth-op", Mode: 0o440, Content: RenderGuestSudoers()},
	}
	return artifacts, nil
}

// RenderGuestNFTables renders the table-scoped 4-chain guest /etc/nftables.conf
// with kernel-expiring timeout sets, pre-established DNS/HTTP(S) evaluation,
// separate WireGuard egress rules, and top-level boot-volatile includes placed
// strictly after the closing brace of `table inet berth`.
func RenderGuestNFTables(spec *config.ClusterSpec, keys GuestKeys) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}
	mask, toProxy, fromProxy, err := resolveCiliumMarks(keys)
	if err != nil {
		return "", err
	}
	hostVPN, err := spec.HostVPNIP()
	if err != nil {
		return "", err
	}
	testPeerVPN, err := resolveTestPeerIP(spec.Network.VPNCIDR, keys.TestPeerOffset)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("#!/usr/sbin/nft -f\n\n")
	// Table-scoped atomic replace preserves Cilium's table ip nat CILIUM_POST_nat.
	b.WriteString("table inet berth\n")
	b.WriteString("delete table inet berth\n\n")
	b.WriteString("table inet berth {\n")
	writeNFTSets(&b)
	writeNFTPreroutingChain(&b, spec)
	writeNFTInputChain(&b, mask, toProxy, hostVPN, testPeerVPN)
	writeNFTForwardChain(&b)
	writeNFTOutputChain(&b, spec, mask, fromProxy)
	b.WriteString("}\n\n")
	// Imperative add element statements require top-level scope after table closure.
	b.WriteString("include \"/run/berth/lease-sets.nft\"\n")
	b.WriteString("include \"/run/berth/maint-sets.nft\"\n")
	return b.String(), nil
}

func resolveCiliumMarks(keys GuestKeys) (mask, toProxy, fromProxy string, err error) {
	mask = keys.CiliumMarkMask
	if mask == "" {
		mask = DefaultCiliumMarkMask
	}
	toProxy = keys.CiliumToProxyMark
	if toProxy == "" {
		toProxy = DefaultCiliumToProxyMark
	}
	fromProxy = keys.CiliumFromProxyMark
	if fromProxy == "" {
		fromProxy = DefaultCiliumFromProxyMark
	}
	for name, val := range map[string]string{
		"ciliumMarkMask":      mask,
		"ciliumToProxyMark":   toProxy,
		"ciliumFromProxyMark": fromProxy,
	} {
		if !hexMarkPattern.MatchString(val) {
			return "", "", "", fmt.Errorf("%s %q must be a hex literal (0x...)", name, val)
		}
	}
	return mask, toProxy, fromProxy, nil
}

func resolveTestPeerIP(vpnCIDR string, offset uint32) (netip.Addr, error) {
	if offset == 0 {
		offset = defaultTestPeerOffset
	}
	prefix, err := netip.ParsePrefix(vpnCIDR)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse vpnCIDR %q: %w", vpnCIDR, err)
	}
	masked := prefix.Masked()
	base := masked.Addr().As4()
	val := binary.BigEndian.Uint32(base[:]) + offset
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], val)
	addr := netip.AddrFrom4(out)
	if !masked.Contains(addr) || addr == masked.Addr() || addr == broadcastIPv4(masked) {
		return netip.Addr{}, fmt.Errorf("test peer offset +%d outside usable range of %s", offset, masked)
	}
	return addr, nil
}

func writeNFTSets(b *strings.Builder) {
	b.WriteString("    set vmnet_gw {\n")
	b.WriteString("        type ipv4_addr\n")
	b.WriteString("    }\n\n")
	b.WriteString("    set bridge100_cidr {\n")
	b.WriteString("        type ipv4_addr\n")
	b.WriteString("        flags interval\n")
	b.WriteString("    }\n\n")
	b.WriteString("    set maint_dns_uids {\n")
	b.WriteString("        typeof meta skuid\n")
	b.WriteString("        flags timeout\n")
	b.WriteString("    }\n\n")
	b.WriteString("    set maint_root_tcp {\n")
	b.WriteString("        type inet_service\n")
	b.WriteString("        flags timeout\n")
	b.WriteString("    }\n\n")
	b.WriteString("    set maint_apt_tcp {\n")
	b.WriteString("        type inet_service\n")
	b.WriteString("        flags timeout\n")
	b.WriteString("    }\n\n")
}

func writeNFTPreroutingChain(b *strings.Builder, spec *config.ClusterSpec) {
	b.WriteString("    chain prerouting {\n")
	b.WriteString("        type filter hook prerouting priority raw; policy accept;\n")
	fmt.Fprintf(b, "        iifname \"eth0\" ip saddr %s counter drop\n", spec.Network.VPNCIDR)
	fmt.Fprintf(b, "        iifname \"eth0\" ip daddr { %s, %s, %s } counter drop\n",
		spec.Network.VIPPoolCIDR, spec.Kubernetes.PodCIDR, spec.Kubernetes.ServiceCIDR)
	b.WriteString("    }\n\n")
}

func writeNFTInputChain(b *strings.Builder, mask, toProxy string, hostVPN, testPeerVPN netip.Addr) {
	b.WriteString("    chain input {\n")
	b.WriteString("        type filter hook input priority filter; policy drop;\n")
	b.WriteString("        iifname \"lo\" accept\n")
	b.WriteString("        ct state established,related accept\n")
	b.WriteString("        iifname \"eth0\" udp sport 67 udp dport 68 accept\n")
	fmt.Fprintf(b, "        iifname { \"lxc*\", \"cilium_host\", \"cilium_net\" } meta mark & %s == %s accept\n", mask, toProxy)
	b.WriteString("        iifname { \"lxc*\", \"cilium_host\", \"cilium_net\" } tcp dport { 6443, 4240 } accept\n")
	fmt.Fprintf(b, "        iifname \"wg0\" ip saddr %s tcp dport { 6443, %d } accept\n", hostVPN, SSHPort)
	fmt.Fprintf(b, "        iifname \"wg0\" ip saddr { %s, %s } icmp type echo-request accept\n", hostVPN, testPeerVPN)
	fmt.Fprintf(b, "        iifname \"eth0\" udp dport %d accept\n", WireGuardPort)
	b.WriteString("    }\n\n")
}

func writeNFTForwardChain(b *strings.Builder) {
	b.WriteString("    chain forward {\n")
	b.WriteString("        type filter hook forward priority filter; policy drop;\n")
	b.WriteString("        ct state established,related accept\n")
	b.WriteString("        iifname \"wg0\" oifname { \"eth0\", \"wg0\" } drop\n")
	b.WriteString("        iifname { \"lxc*\", \"cilium_*\" } accept\n")
	b.WriteString("        iifname \"wg0\" oifname { \"lxc*\", \"cilium_host\" } accept\n")
	b.WriteString("    }\n\n")
}

func writeNFTOutputChain(b *strings.Builder, spec *config.ClusterSpec, mask, fromProxy string) {
	b.WriteString("    chain output {\n")
	b.WriteString("        type filter hook output priority filter; policy drop;\n")
	fmt.Fprintf(b, "        oifname { \"lo\", \"cilium_host\", \"cilium_net\", \"lxc*\" } meta mark & %s == %s counter accept\n", mask, fromProxy)
	b.WriteString("        oifname { \"lo\", \"cilium_host\", \"cilium_net\", \"lxc*\", \"wg0\" } accept\n")
	// Evaluate eth0 DNS and HTTP(S) BEFORE ct state established,related so expired
	// maintenance windows sever even already-established sockets.
	b.WriteString("        meta skuid \"_chrony\" oifname \"eth0\" ip daddr @vmnet_gw meta l4proto { tcp, udp } th dport 53 accept\n")
	b.WriteString("        meta skuid @maint_dns_uids oifname \"eth0\" ip daddr @vmnet_gw meta l4proto { tcp, udp } th dport 53 accept\n")
	b.WriteString("        meta skuid \"root\" oifname \"eth0\" tcp dport @maint_root_tcp accept\n")
	b.WriteString("        meta skuid \"_apt\" oifname \"eth0\" tcp dport @maint_apt_tcp accept\n")
	b.WriteString("        oifname \"eth0\" meta l4proto { tcp, udp } th dport 53 counter drop\n")
	b.WriteString("        oifname \"eth0\" tcp dport { 80, 443 } counter drop\n")
	b.WriteString("        ct state established,related accept\n")
	b.WriteString("        oifname \"eth0\" udp sport 68 udp dport 67 accept\n")
	b.WriteString("        meta skuid \"_chrony\" oifname \"eth0\" udp dport 123 accept\n")
	b.WriteString("        oifname \"eth0\" udp dport 123 counter drop\n")
	if spec.Network.Profile == config.ProfileRoamingWG {
		fmt.Fprintf(b, "        oifname \"eth0\" udp sport %d accept\n", WireGuardPort)
	} else {
		// Two separate rules avoid nftables 1.0.9 rejecting @set inside an anonymous set.
		fmt.Fprintf(b, "        oifname \"eth0\" ip daddr @bridge100_cidr udp sport %d accept\n", WireGuardPort)
		fmt.Fprintf(b, "        oifname \"eth0\" ip daddr %s udp sport %d accept\n", spec.Network.LANCIDR, WireGuardPort)
	}
	b.WriteString("    }\n")
}

// RenderGuestSSHDConfig renders hardened /etc/ssh/sshd_config.d/90-berth.conf
// pinned exclusively to the guest WireGuard IP and berth-op user.
func RenderGuestSSHDConfig(spec *config.ClusterSpec) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("AddressFamily inet\n")
	fmt.Fprintf(&b, "ListenAddress %s\n", guestVPN)
	fmt.Fprintf(&b, "Port %d\n", SSHPort)
	fmt.Fprintf(&b, "AllowUsers %s\n", GuestSSHUser)
	b.WriteString("PasswordAuthentication no\n")
	b.WriteString("KbdInteractiveAuthentication no\n")
	b.WriteString("PermitRootLogin no\n")
	b.WriteString("PubkeyAuthentication yes\n")
	b.WriteString("AllowTcpForwarding no\n")
	b.WriteString("AllowAgentForwarding no\n")
	b.WriteString("X11Forwarding no\n")
	b.WriteString("PermitTunnel no\n")
	return b.String(), nil
}

// RenderGuestTmpfiles renders /etc/tmpfiles.d/berth.conf seeding boot-volatile
// empty nftables include files and the 0600 maintenance lock before nftables.service starts.
func RenderGuestTmpfiles() string {
	return strings.Join([]string{
		"d /run/berth 0755 root root -",
		"f /run/berth/lease-sets.nft 0644 root root -",
		"f /run/berth/maint-sets.nft 0644 root root -",
		"f /run/berth-maint.lock 0600 root root -",
	}, "\n") + "\n"
}

// RenderGuestSudoers renders zero-wildcard /etc/sudoers.d/berth-op restricting
// berth-op exclusively to the four fixed root-owned guest helpers.
func RenderGuestSudoers() string {
	return strings.Join([]string{
		"Defaults:berth-op !requiretty, secure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"",
		"berth-op ALL=(root) NOPASSWD: \\",
		"    /usr/local/libexec/berth-bootstrap-k3s \"\", \\",
		"    /usr/local/libexec/berth-kubeconfig \"\", \\",
		"    /usr/local/libexec/berth-maint open --mode apt, \\",
		"    /usr/local/libexec/berth-maint open --mode pull, \\",
		"    /usr/local/libexec/berth-maint close, \\",
		"    /usr/local/libexec/berth-maint apt-upgrade, \\",
		"    /usr/local/libexec/berth-maint wg-peer-replace, \\",
		"    /usr/local/libexec/berth-maint dns-probe, \\",
		"    /usr/local/libexec/berth-maint diag, \\",
		"    /usr/local/libexec/berth-maint k3s-config-check, \\",
		"    /usr/local/libexec/berth-maint nft-list, \\",
		"    /usr/local/libexec/berth-maint ss-tlnp, \\",
		"    /usr/local/libexec/berth-maint wg-dump, \\",
		"    /usr/local/libexec/berth-image-import",
	}, "\n") + "\n"
}

// RenderHostSudoers renders zero-wildcard /etc/sudoers.d/berth-operator allowing
// operatorSubject NOPASSWD strictly for exact zero-arg `berth ingress close`
// and `berth ingress open`.
func RenderHostSudoers(operatorSubject, berthBin string) (GuestArtifact, error) {
	if operatorSubject == "" {
		operatorSubject = "%admin"
	}
	if !sudoUserPattern.MatchString(operatorSubject) {
		return GuestArtifact{}, fmt.Errorf("invalid sudoers subject %q", operatorSubject)
	}
	if berthBin == "" {
		berthBin = DefaultHostBerthBin
	}
	if !isCleanAbsPath(berthBin) || !safeHostBinPattern.MatchString(berthBin) {
		return GuestArtifact{}, fmt.Errorf("berth binary path %q must be a clean absolute path without sudoers metacharacters", berthBin)
	}
	content := fmt.Sprintf(
		"Defaults:%s !requiretty\n%s ALL=(root) NOPASSWD: %s ingress close, %s ingress open\n",
		operatorSubject, operatorSubject, berthBin, berthBin,
	)
	return GuestArtifact{
		Path:    DefaultPaths().HostSudoers,
		Mode:    0o440,
		Content: content,
	}, nil
}

func renderSSHSystemdDropIn() string {
	return "[Unit]\nRequires=wg-quick@wg0.service\nAfter=wg-quick@wg0.service\n"
}

func renderNFTablesDropIn() string {
	return strings.Join([]string{
		"[Unit]",
		"Before=network-pre.target",
		"After=systemd-tmpfiles-setup.service",
		"",
		"[Service]",
		"ExecStop=",
		"ExecReload=",
		"ExecReload=/usr/bin/flock /run/berth-maint.lock /usr/local/libexec/berth-nft-reload",
	}, "\n") + "\n"
}

func renderRequiresNFTDropIn() string {
	return "[Unit]\nRequires=nftables.service\nAfter=nftables.service\n"
}

func renderWGQuickDropIn() string {
	return strings.Join([]string{
		"[Unit]",
		"Requires=nftables.service berth-net-sync-boot.service",
		"After=nftables.service berth-net-sync-boot.service",
	}, "\n") + "\n"
}

func renderK3sDropIn() string {
	return strings.Join([]string{
		"[Unit]",
		"Requires=nftables.service berth-net-sync-boot.service",
		"After=nftables.service berth-net-sync-boot.service wg-quick@wg0.service",
		"Wants=wg-quick@wg0.service",
		"",
		"[Service]",
		"UMask=0027",
	}, "\n") + "\n"
}

func renderNetSyncBootUnit() string {
	return strings.Join([]string{
		"[Unit]",
		"Description=Berth initial DHCP lease sync to nftables and resolv.conf",
		"Requires=nftables.service",
		"After=nftables.service systemd-networkd-wait-online.service",
		"Wants=systemd-networkd-wait-online.service",
		"Before=wg-quick@wg0.service k3s.service",
		"",
		"[Service]",
		"Type=oneshot",
		"RemainAfterExit=yes",
		"ExecStart=/usr/local/libexec/berth-net-sync --boot",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
	}, "\n") + "\n"
}

func renderNetSyncPathUnit() string {
	return strings.Join([]string{
		"[Unit]",
		"Description=Watch systemd-networkd leases for Berth runtime net sync",
		"",
		"[Path]",
		"PathChanged=/run/systemd/netif/leases",
		"Unit=berth-net-sync.service",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
	}, "\n") + "\n"
}

func renderNetSyncRuntimeUnit() string {
	return strings.Join([]string{
		"[Unit]",
		"Description=Berth runtime DHCP lease sync to nftables and resolv.conf",
		"After=nftables.service",
		"StartLimitIntervalSec=0",
		"",
		"[Service]",
		"Type=oneshot",
		"RemainAfterExit=no",
		"ExecStart=/usr/local/libexec/berth-net-sync",
	}, "\n") + "\n"
}

func renderMaintCloseService() string {
	return strings.Join([]string{
		"[Unit]",
		"Description=Berth automatic maintenance window failsafe close",
		"",
		"[Service]",
		"Type=oneshot",
		"ExecStart=/usr/local/libexec/berth-maint close --timer",
	}, "\n") + "\n"
}

func renderMaintCloseTimer() string {
	return strings.Join([]string{
		"[Unit]",
		"Description=Berth maintenance window 30-minute failsafe timer",
		"",
		"[Timer]",
		"OnActiveSec=30m",
		"AccuracySec=1s",
		"Unit=berth-maint-close.service",
	}, "\n") + "\n"
}

func renderMaintAptService() string {
	return strings.Join([]string{
		"[Unit]",
		"Description=Berth attended APT security upgrade",
		"",
		"[Service]",
		"Type=oneshot",
		"Environment=DEBIAN_FRONTEND=noninteractive",
		"ExecStart=/usr/bin/apt-get update",
		"ExecStart=/usr/bin/apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold dist-upgrade",
	}, "\n") + "\n"
}
