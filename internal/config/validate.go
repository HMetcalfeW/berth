package config

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	pinnedVersionRe = regexp.MustCompile(`^[vV]?[0-9]+\.[0-9]+\.[0-9]+([+-][A-Za-z0-9._-]+)?$`)

	allowedMountOptions = map[string]struct{}{
		"nodev":             {},
		"nosuid":            {},
		"noexec":            {},
		"noatime":           {},
		"nodiratime":        {},
		"relatime":          {},
		"barrier=1":         {},
		"data=ordered":      {},
		"errors=remount-ro": {},
	}

	rfc1918Prefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
)

type namedPrefix struct {
	name   string
	prefix netip.Prefix
}

type namedField struct {
	name  string
	value string
}

// Validate checks every closed-schema, network, security, PKI, and credential-free
// invariant on the ClusterSpec.
func (s *ClusterSpec) Validate() error {
	if err := validateNoSecrets(s); err != nil {
		return err
	}
	if err := validateHeader(s); err != nil {
		return err
	}
	if err := validateVM(&s.VM); err != nil {
		return err
	}
	podPrefix, svcPrefix, err := validateKubernetes(&s.Kubernetes)
	if err != nil {
		return err
	}
	if err := validateSecurity(&s.Security); err != nil {
		return err
	}
	if err := validatePrivateDomain(s.PKI.PrivateDomain); err != nil {
		return err
	}
	vpnPrefix, vipPrefix, lanPrefix, err := checkNetwork(&s.Network, s.PKI.PrivateDomain)
	if err != nil {
		return err
	}
	if err := validatePKI(&s.PKI, vipPrefix, s.Network.ExposedServices); err != nil {
		return err
	}
	return validatePrefixDisjointness([]namedPrefix{
		{name: "network.vpnCIDR", prefix: vpnPrefix},
		{name: "network.vipPoolCIDR", prefix: vipPrefix},
		{name: "kubernetes.podCIDR", prefix: podPrefix},
		{name: "kubernetes.serviceCIDR", prefix: svcPrefix},
		{name: "network.lanCIDR", prefix: lanPrefix},
	})
}

// ValidateWithBridgeSubnet validates the ClusterSpec and ensures the runtime vmnet
// bridge100 IPv4 subnet is disjoint from all five configured CIDRs.
func (s *ClusterSpec) ValidateWithBridgeSubnet(bridge netip.Prefix) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if !bridge.IsValid() || !bridge.Addr().Is4() {
		return errors.New("bridge subnet must be a valid IPv4 prefix")
	}
	if bridge.Bits() < minIPv4PrefixBits || bridge.Bits() > 30 {
		return fmt.Errorf("bridge subnet %s prefix length must be between /%d and /30", bridge, minIPv4PrefixBits)
	}
	masked := bridge.Masked()
	for _, reserved := range reservedIPv4Prefixes {
		if masked.Overlaps(reserved) {
			return fmt.Errorf("bridge subnet %s overlaps reserved range %s", masked, reserved)
		}
	}

	// All five CIDRs were already validated by s.Validate().
	prefixes := []namedPrefix{
		{name: "network.vpnCIDR", prefix: netip.MustParsePrefix(s.Network.VPNCIDR)},
		{name: "network.vipPoolCIDR", prefix: netip.MustParsePrefix(s.Network.VIPPoolCIDR)},
		{name: "kubernetes.podCIDR", prefix: netip.MustParsePrefix(s.Kubernetes.PodCIDR)},
		{name: "kubernetes.serviceCIDR", prefix: netip.MustParsePrefix(s.Kubernetes.ServiceCIDR)},
		{name: "network.lanCIDR", prefix: netip.MustParsePrefix(s.Network.LANCIDR)},
	}
	for _, p := range prefixes {
		if masked.Overlaps(p.prefix) {
			return fmt.Errorf("bridge subnet %s overlaps %s (%s)", masked, p.name, p.prefix)
		}
	}
	return nil
}

// ValidateMAC validates a 6-octet colon-separated unicast non-zero MAC address and
// returns its canonical lowercase representation.
func ValidateMAC(raw string) (string, error) {
	parts := strings.Split(raw, ":")
	if len(parts) != 6 {
		return "", fmt.Errorf("MAC address %q must have 6 colon-separated octets", raw)
	}
	var octets [6]byte
	var allZero byte
	for i, part := range parts {
		if len(part) != 2 {
			return "", fmt.Errorf("MAC address %q octet %d must be 2 hex digits", raw, i)
		}
		v, err := strconv.ParseUint(part, 16, 8)
		if err != nil {
			return "", fmt.Errorf("MAC address %q octet %d is invalid hex: %w", raw, i, err)
		}
		octets[i] = byte(v)
		allZero |= octets[i]
	}
	if allZero == 0 {
		return "", fmt.Errorf("MAC address %q must not be all zeros", raw)
	}
	if octets[0]&0x01 != 0 {
		return "", fmt.Errorf("MAC address %q must be unicast (multicast bit set)", raw)
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
		octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]), nil
}

func validateHeader(s *ClusterSpec) error {
	if s.APIVersion != APIVersion {
		return fmt.Errorf("apiVersion %q must be %q", s.APIVersion, APIVersion)
	}
	if s.Kind != Kind {
		return fmt.Errorf("kind %q must be %q", s.Kind, Kind)
	}
	if !isDNS1123Label(s.Metadata.Name) {
		return fmt.Errorf("metadata.name %q must be a valid DNS-1123 label", s.Metadata.Name)
	}
	return nil
}

func validateVM(vm *VMSpec) error {
	if vm.CPUs < MinCPUs || vm.CPUs > MaxCPUs {
		return fmt.Errorf("vm.cpus %d must be between %d and %d", vm.CPUs, MinCPUs, MaxCPUs)
	}
	if vm.MemoryMiB < MinMemoryMiB || vm.MemoryMiB > MaxMemoryMiB {
		return fmt.Errorf("vm.memoryMiB %d must be between %d and %d", vm.MemoryMiB, MinMemoryMiB, MaxMemoryMiB)
	}
	if vm.RootDiskGiB < MinRootDiskGiB || vm.RootDiskGiB > MaxRootDiskGiB {
		return fmt.Errorf("vm.rootDiskGiB %d must be between %d and %d", vm.RootDiskGiB, MinRootDiskGiB, MaxRootDiskGiB)
	}
	canonicalMAC, err := ValidateMAC(vm.MACAddress)
	if err != nil {
		return fmt.Errorf("vm.macAddress: %w", err)
	}
	if vm.MACAddress != canonicalMAC {
		return fmt.Errorf("vm.macAddress %q must be lowercase (%q)", vm.MACAddress, canonicalMAC)
	}
	if err := validateUbuntuReleaseDate(vm.UbuntuReleaseDate); err != nil {
		return err
	}
	if vm.SnapshotURL != "" {
		if err := validateSnapshotURL(vm.SnapshotURL); err != nil {
			return err
		}
	}
	if !isCleanAbsPath(vm.VFKitPath) {
		return fmt.Errorf("vm.vfkitPath %q must be a clean absolute path", vm.VFKitPath)
	}
	if vm.VFKitSHA256 != "" && !isLowerHex64(vm.VFKitSHA256) {
		return fmt.Errorf("vm.vfkitSHA256 %q must be 64 lowercase hex characters", vm.VFKitSHA256)
	}
	return nil
}

func validateUbuntuReleaseDate(date string) error {
	if len(date) != 8 {
		return fmt.Errorf("vm.ubuntuReleaseDate %q must be YYYYMMDD", date)
	}
	parsed, err := time.Parse("20060102", date)
	if err != nil || parsed.Format("20060102") != date {
		return fmt.Errorf("vm.ubuntuReleaseDate %q is not a valid calendar date", date)
	}
	if parsed.Year() < 2024 || parsed.Year() > 2100 {
		return fmt.Errorf("vm.ubuntuReleaseDate %q year out of supported range", date)
	}
	return nil
}

func validateSnapshotURL(raw string) error {
	if strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("vm.snapshotURL %q must not contain whitespace", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("vm.snapshotURL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("vm.snapshotURL %q must use https scheme", raw)
	}
	if u.User != nil {
		return errors.New("vm.snapshotURL must not contain userinfo credentials")
	}
	if u.Opaque != "" || u.Hostname() != "snapshot.ubuntu.com" {
		return fmt.Errorf("vm.snapshotURL %q host must be snapshot.ubuntu.com", raw)
	}
	if u.Port() != "" && u.Port() != "443" {
		return fmt.Errorf("vm.snapshotURL %q must not specify a non-443 port", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("vm.snapshotURL %q must not contain query parameters or fragments", raw)
	}
	return nil
}

func validateKubernetes(k *KubernetesSpec) (podPrefix, svcPrefix netip.Prefix, err error) {
	if err = validateVersions(&k.Versions); err != nil {
		return netip.Prefix{}, netip.Prefix{}, err
	}
	podPrefix, err = parseRFC1918Prefix(k.PodCIDR, 24)
	if err != nil {
		return netip.Prefix{}, netip.Prefix{}, fmt.Errorf("kubernetes.podCIDR: %w", err)
	}
	svcPrefix, err = parseRFC1918Prefix(k.ServiceCIDR, 24)
	if err != nil {
		return netip.Prefix{}, netip.Prefix{}, fmt.Errorf("kubernetes.serviceCIDR: %w", err)
	}
	if err = validateLocalVolumes(k.LocalVolumes); err != nil {
		return netip.Prefix{}, netip.Prefix{}, err
	}
	return podPrefix, svcPrefix, nil
}

func validateVersions(v *VersionTuple) error {
	required := []namedField{
		{name: "kubernetes.versions.k3s", value: v.K3s},
		{name: "kubernetes.versions.cilium", value: v.Cilium},
		{name: "kubernetes.versions.coreDNS", value: v.CoreDNS},
		{name: "kubernetes.versions.localPathProvisioner", value: v.LocalPathProvisioner},
	}
	for _, f := range required {
		if err := validatePinnedVersion(f.name, f.value); err != nil {
			return err
		}
	}
	if v.LocalPathHelperImage != "" {
		if err := validateDigestPinnedImage("kubernetes.versions.localPathHelperImage", v.LocalPathHelperImage); err != nil {
			return err
		}
	}
	return nil
}

func validatePinnedVersion(field, val string) error {
	if val == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	if !pinnedVersionRe.MatchString(val) {
		return fmt.Errorf("%s %q must be a pinned semantic version (X.Y.Z)", field, val)
	}
	return nil
}

func validateDigestPinnedImage(field, ref string) error {
	if strings.TrimSpace(ref) != ref || strings.ContainsAny(ref, " \t\r\n*?;&|`$\"'#\\") {
		return fmt.Errorf("%s %q contains invalid characters or wildcards", field, ref)
	}
	repo, digest, ok := strings.Cut(ref, "@sha256:")
	if !ok || repo == "" || !isLowerHex64(digest) {
		return fmt.Errorf("%s %q must be pinned with @sha256:<64-lowercase-hex>", field, ref)
	}
	lastSlash := strings.LastIndex(repo, "/")
	tail := repo[lastSlash+1:]
	if _, tag, hasTag := strings.Cut(tail, ":"); hasTag {
		if isForbiddenFloatingRef(strings.ToLower(tag)) {
			return fmt.Errorf("%s %q must not use floating tag %q", field, ref, tag)
		}
	}
	return nil
}

func isForbiddenFloatingRef(s string) bool {
	switch s {
	case "latest", "main", "master", "edge":
		return true
	default:
		return false
	}
}

func validateLocalVolumes(vols []LocalVolumeSpec) error {
	seenNames := make(map[string]struct{}, len(vols))
	seenPaths := make(map[string]struct{}, len(vols))
	for i, vol := range vols {
		if !isDNS1123Label(vol.Name) {
			return fmt.Errorf("kubernetes.localVolumes[%d].name %q must be a valid DNS-1123 label", i, vol.Name)
		}
		if vol.Name == "root" || vol.Name == "efi-vars" {
			return fmt.Errorf("kubernetes.localVolumes[%d].name %q is reserved", i, vol.Name)
		}
		if _, dup := seenNames[vol.Name]; dup {
			return fmt.Errorf("kubernetes.localVolumes[%d].name %q is duplicated", i, vol.Name)
		}
		seenNames[vol.Name] = struct{}{}

		if vol.SizeGiB < MinLocalVolumeGiB || vol.SizeGiB > MaxLocalVolumeGiB {
			return fmt.Errorf("kubernetes.localVolumes[%d].sizeGiB %d must be between %d and %d",
				i, vol.SizeGiB, MinLocalVolumeGiB, MaxLocalVolumeGiB)
		}
		if err := validateMountOptions(vol.MountOptions); err != nil {
			return fmt.Errorf("kubernetes.localVolumes[%d].mountOptions: %w", i, err)
		}
		mountPath := EffectiveVolumeMountPath(vol)
		if err := validateVolumeMountPath(vol.Name, mountPath); err != nil {
			return fmt.Errorf("kubernetes.localVolumes[%d].mountPath: %w", i, err)
		}
		if _, dup := seenPaths[mountPath]; dup {
			return fmt.Errorf("kubernetes.localVolumes[%d].mountPath %q is duplicated", i, mountPath)
		}
		seenPaths[mountPath] = struct{}{}
	}
	return nil
}

func validateMountOptions(opts []string) error {
	if len(opts) == 0 {
		return errors.New("must include nodev, nosuid, and noexec")
	}
	seen := make(map[string]struct{}, len(opts))
	for _, opt := range opts {
		if _, ok := allowedMountOptions[opt]; !ok {
			return fmt.Errorf("mount option %q is not in safe ext4 allowlist", opt)
		}
		if _, dup := seen[opt]; dup {
			return fmt.Errorf("duplicate mount option %q", opt)
		}
		seen[opt] = struct{}{}
	}
	for _, req := range []string{"nodev", "nosuid", "noexec"} {
		if _, ok := seen[req]; !ok {
			return fmt.Errorf("missing required mount option %q", req)
		}
	}
	return nil
}

func validateVolumeMountPath(name, mountPath string) error {
	if !isCleanAbsPath(mountPath) || strings.Contains(mountPath, ",") {
		return fmt.Errorf("%q must be a clean absolute path without commas", mountPath)
	}
	expectedPrefix := DefaultVolumesRoot + "/" + name
	if mountPath != expectedPrefix && !strings.HasPrefix(mountPath, expectedPrefix+"/") {
		return fmt.Errorf("%q must reside under %q", mountPath, expectedPrefix)
	}
	return nil
}

func validateSecurity(sec *SecuritySpec) error {
	seenNS := make(map[string]struct{}, len(sec.NamespacePSA))
	for i, psa := range sec.NamespacePSA {
		if !isDNS1123Label(psa.Name) {
			return fmt.Errorf("security.namespacePSA[%d].name %q must be a valid DNS-1123 label", i, psa.Name)
		}
		if _, dup := seenNS[psa.Name]; dup {
			return fmt.Errorf("security.namespacePSA[%d].name %q is duplicated", i, psa.Name)
		}
		seenNS[psa.Name] = struct{}{}
		if err := validateNamespacePSA(psa); err != nil {
			return fmt.Errorf("security.namespacePSA[%d] (%s): %w", i, psa.Name, err)
		}
	}
	if err := validatePolicyLock(&sec.PolicyLock); err != nil {
		return err
	}
	return validateAppArmorProfiles(sec.AppArmorUsernsProfiles)
}

func validateNamespacePSA(psa NamespacePSASpec) error {
	if err := validatePSALevel(psa.Enforce); err != nil {
		return err
	}
	if psa.Warn != PSALevelRestricted {
		return fmt.Errorf("warn %q must be %q", psa.Warn, PSALevelRestricted)
	}
	if psa.Audit != PSALevelRestricted {
		return fmt.Errorf("audit %q must be %q", psa.Audit, PSALevelRestricted)
	}
	if psa.Name == "kube-system" && psa.Enforce != PSALevelPrivileged {
		return fmt.Errorf("kube-system enforce %q must be %q", psa.Enforce, PSALevelPrivileged)
	}
	return nil
}

func validatePSALevel(level string) error {
	switch level {
	case PSALevelPrivileged, PSALevelBaseline, PSALevelRestricted:
		return nil
	default:
		return fmt.Errorf("enforce %q must be privileged, baseline, or restricted", level)
	}
}

func validatePolicyLock(pl *PolicyLockSpec) error {
	seenNS := make(map[string]struct{}, len(pl.ExtraNamespaces))
	for i, ns := range pl.ExtraNamespaces {
		if !isDNS1123Label(ns) {
			return fmt.Errorf("security.policyLock.extraNamespaces[%d] %q must be a valid DNS-1123 label", i, ns)
		}
		if _, dup := seenNS[ns]; dup {
			return fmt.Errorf("security.policyLock.extraNamespaces[%d] %q is duplicated", i, ns)
		}
		seenNS[ns] = struct{}{}
	}
	seenSubj := make(map[string]struct{}, len(pl.AllowedSubjects))
	for i, subj := range pl.AllowedSubjects {
		if !isValidPolicySubject(subj) {
			return fmt.Errorf("security.policyLock.allowedSubjects[%d] %q is invalid", i, subj)
		}
		if _, dup := seenSubj[subj]; dup {
			return fmt.Errorf("security.policyLock.allowedSubjects[%d] %q is duplicated", i, subj)
		}
		seenSubj[subj] = struct{}{}
	}
	return nil
}

func validateAppArmorProfiles(profiles []string) error {
	seen := make(map[string]struct{}, len(profiles))
	for i, p := range profiles {
		if !isValidProfileName(p) {
			return fmt.Errorf("security.appArmorUsernsProfiles[%d] %q is invalid", i, p)
		}
		if _, dup := seen[p]; dup {
			return fmt.Errorf("security.appArmorUsernsProfiles[%d] %q is duplicated", i, p)
		}
		seen[p] = struct{}{}
	}
	return nil
}

func checkNetwork(netSpec *NetworkSpec, privateDomain string) (vpnPrefix, vipPrefix, lanPrefix netip.Prefix, err error) {
	if netSpec.Profile != ProfileLANOnly && netSpec.Profile != ProfileRoamingWG {
		return netip.Prefix{}, netip.Prefix{}, netip.Prefix{},
			fmt.Errorf("network.profile %q must be %q or %q", netSpec.Profile, ProfileLANOnly, ProfileRoamingWG)
	}
	vpnPrefix, err = parseVPNPrefix(netSpec.VPNCIDR)
	if err != nil {
		return netip.Prefix{}, netip.Prefix{}, netip.Prefix{}, fmt.Errorf("network.vpnCIDR: %w", err)
	}
	vipPrefix, err = parseRFC1918Prefix(netSpec.VIPPoolCIDR, 30)
	if err != nil {
		return netip.Prefix{}, netip.Prefix{}, netip.Prefix{}, fmt.Errorf("network.vipPoolCIDR: %w", err)
	}
	lanPrefix, err = parseUsableIPv4Prefix(netSpec.LANCIDR, 30)
	if err != nil {
		return netip.Prefix{}, netip.Prefix{}, netip.Prefix{}, fmt.Errorf("network.lanCIDR: %w", err)
	}
	guestIP, err := addIPv4Offset(vpnPrefix, guestVPNOffset)
	if err != nil {
		return netip.Prefix{}, netip.Prefix{}, netip.Prefix{}, fmt.Errorf("network.vpnCIDR guest IP: %w", err)
	}
	hostIP, err := addIPv4Offset(vpnPrefix, hostVPNOffset)
	if err != nil {
		return netip.Prefix{}, netip.Prefix{}, netip.Prefix{}, fmt.Errorf("network.vpnCIDR host IP: %w", err)
	}
	if err = validatePeers(netSpec.Peers, vpnPrefix, guestIP, hostIP); err != nil {
		return netip.Prefix{}, netip.Prefix{}, netip.Prefix{}, err
	}
	if err = validateExposedServices(netSpec.ExposedServices, vpnPrefix, vipPrefix, privateDomain); err != nil {
		return netip.Prefix{}, netip.Prefix{}, netip.Prefix{}, err
	}
	if err = validateAllowedUpstreamDNSZones(netSpec.AllowedUpstreamDNSZones, privateDomain); err != nil {
		return netip.Prefix{}, netip.Prefix{}, netip.Prefix{}, err
	}
	return vpnPrefix, vipPrefix, lanPrefix, nil
}

func validatePeers(peers []PeerSpec, vpnPrefix netip.Prefix, guestIP, hostIP netip.Addr) error {
	seenNames := make(map[string]struct{}, len(peers))
	seenKeys := make(map[string]struct{}, len(peers))
	seenAddrs := make(map[netip.Addr]struct{}, len(peers))
	netAddr := vpnPrefix.Addr()
	bcastAddr := broadcastIPv4(vpnPrefix)

	for i, peer := range peers {
		if !isDNS1123Label(peer.Name) {
			return fmt.Errorf("network.peers[%d].name %q must be a valid DNS-1123 label", i, peer.Name)
		}
		if _, dup := seenNames[peer.Name]; dup {
			return fmt.Errorf("network.peers[%d].name %q is duplicated", i, peer.Name)
		}
		seenNames[peer.Name] = struct{}{}

		if err := validateWireGuardPublicKey(peer.PublicKey); err != nil {
			return fmt.Errorf("network.peers[%d].publicKey: %w", i, err)
		}
		if _, dup := seenKeys[peer.PublicKey]; dup {
			return fmt.Errorf("network.peers[%d].publicKey is duplicated", i)
		}
		seenKeys[peer.PublicKey] = struct{}{}

		addr, err := parsePeerAddress(peer.Address, vpnPrefix, netAddr, bcastAddr, guestIP, hostIP)
		if err != nil {
			return fmt.Errorf("network.peers[%d].address: %w", i, err)
		}
		if _, dup := seenAddrs[addr]; dup {
			return fmt.Errorf("network.peers[%d].address %q is duplicated", i, peer.Address)
		}
		seenAddrs[addr] = struct{}{}
	}
	return nil
}

func validateWireGuardPublicKey(key string) error {
	if key == "" {
		return errors.New("must not be empty")
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return fmt.Errorf("invalid base64: %w", err)
	}
	if len(raw) != 32 {
		return fmt.Errorf("decoded key length %d must be 32 bytes", len(raw))
	}
	if base64.StdEncoding.EncodeToString(raw) != key {
		return errors.New("must be canonical standard base64")
	}
	var nonZero byte
	for _, b := range raw {
		nonZero |= b
	}
	if nonZero == 0 {
		return errors.New("must not be all zeros")
	}
	return nil
}

func parsePeerAddress(raw string, vpnPrefix netip.Prefix, netAddr, bcastAddr, guestIP, hostIP netip.Addr) (netip.Addr, error) {
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.Addr().Is4() || p.Bits() != 32 {
		return netip.Addr{}, fmt.Errorf("%q must be an IPv4 /32 prefix", raw)
	}
	addr := p.Addr()
	if !vpnPrefix.Contains(addr) {
		return netip.Addr{}, fmt.Errorf("%s is outside network.vpnCIDR (%s)", addr, vpnPrefix)
	}
	switch addr {
	case netAddr, bcastAddr, guestIP, hostIP:
		return netip.Addr{}, fmt.Errorf("%s is reserved within %s", addr, vpnPrefix)
	}
	return addr, nil
}

func validateExposedServices(svcs []ExposedServiceSpec, vpnPrefix, vipPool netip.Prefix, privateDomain string) error {
	seenNames := make(map[string]struct{}, len(svcs))
	seenVIPs := make(map[netip.Addr]struct{}, len(svcs))
	seenDNS := make(map[string]struct{}, len(svcs))

	for i := range svcs {
		svc := &svcs[i]
		if !isDNS1123Label(svc.Name) {
			return fmt.Errorf("network.exposedServices[%d].name %q must be a valid DNS-1123 label", i, svc.Name)
		}
		if _, dup := seenNames[svc.Name]; dup {
			return fmt.Errorf("network.exposedServices[%d].name %q is duplicated", i, svc.Name)
		}
		seenNames[svc.Name] = struct{}{}

		vip, err := validateExposedService(svc, vpnPrefix, vipPool, privateDomain)
		if err != nil {
			return fmt.Errorf("network.exposedServices[%d] (%s): %w", i, svc.Name, err)
		}
		if _, dup := seenVIPs[vip]; dup {
			return fmt.Errorf("network.exposedServices[%d] (%s): vip %s is duplicated", i, svc.Name, vip)
		}
		seenVIPs[vip] = struct{}{}

		if _, dup := seenDNS[svc.DNSName]; dup {
			return fmt.Errorf("network.exposedServices[%d] (%s): dnsName %q is duplicated", i, svc.Name, svc.DNSName)
		}
		seenDNS[svc.DNSName] = struct{}{}
	}
	return nil
}

func validateExposedService(svc *ExposedServiceSpec, vpnPrefix, vipPool netip.Prefix, privateDomain string) (netip.Addr, error) {
	vip, err := netip.ParseAddr(svc.VIP)
	if err != nil || !vip.Is4() {
		return netip.Addr{}, fmt.Errorf("vip %q must be a valid IPv4 address", svc.VIP)
	}
	if !vipPool.Contains(vip) || vip == vipPool.Addr() || vip == broadcastIPv4(vipPool) {
		return netip.Addr{}, fmt.Errorf("vip %s must be a usable host address inside %s", vip, vipPool)
	}
	if err := validateServicePorts(svc.Ports); err != nil {
		return netip.Addr{}, err
	}
	if err := validateSelector(svc.Selector); err != nil {
		return netip.Addr{}, err
	}
	if !isDNS1123Label(svc.BackendNamespace) {
		return netip.Addr{}, fmt.Errorf("backendNamespace %q must be a valid DNS-1123 label", svc.BackendNamespace)
	}
	switch svc.BackendNamespace {
	case "kube-system", "kube-public", "kube-node-lease", "berth-system":
		return netip.Addr{}, fmt.Errorf("backendNamespace %q is a reserved system namespace", svc.BackendNamespace)
	}
	if svc.BackendServiceAccount == "default" {
		return netip.Addr{}, errors.New("backendServiceAccount must not be \"default\"")
	}
	if !isDNS1123Subdomain(svc.BackendServiceAccount) {
		return netip.Addr{}, fmt.Errorf("backendServiceAccount %q must be a valid service account name", svc.BackendServiceAccount)
	}
	if !isStrictSubdomain(svc.DNSName, privateDomain) {
		return netip.Addr{}, fmt.Errorf("dnsName %q must be a strict subdomain of %q", svc.DNSName, privateDomain)
	}
	if err := validateAllowedPeerCIDRs(svc.AllowedPeerCIDRs, vpnPrefix); err != nil {
		return netip.Addr{}, err
	}
	if svc.TLSSecretRef != "" && !isDNS1123Subdomain(svc.TLSSecretRef) {
		return netip.Addr{}, fmt.Errorf("tlsSecretRef %q must be a valid Kubernetes secret name", svc.TLSSecretRef)
	}
	return vip, nil
}

func validateServicePorts(ports []ServicePortSpec) error {
	if len(ports) == 0 {
		return errors.New("ports must not be empty")
	}
	type portKey struct {
		port     int
		protocol string
	}
	seenPorts := make(map[portKey]struct{}, len(ports))
	seenNames := make(map[string]struct{}, len(ports))
	for i, p := range ports {
		if p.Port < 1 || p.Port > 65535 {
			return fmt.Errorf("ports[%d].port %d must be between 1 and 65535", i, p.Port)
		}
		if p.Protocol != "TCP" && p.Protocol != "UDP" {
			return fmt.Errorf("ports[%d].protocol %q must be TCP or UDP", i, p.Protocol)
		}
		key := portKey{port: p.Port, protocol: p.Protocol}
		if _, dup := seenPorts[key]; dup {
			return fmt.Errorf("ports[%d] duplicates %d/%s", i, p.Port, p.Protocol)
		}
		seenPorts[key] = struct{}{}

		if err := validateTargetPort(p.TargetPort); err != nil {
			return fmt.Errorf("ports[%d].targetPort: %w", i, err)
		}
		if p.Name != "" {
			if !isValidPortName(p.Name) {
				return fmt.Errorf("ports[%d].name %q is invalid", i, p.Name)
			}
			if _, dup := seenNames[p.Name]; dup {
				return fmt.Errorf("ports[%d].name %q is duplicated", i, p.Name)
			}
			seenNames[p.Name] = struct{}{}
		}
	}
	return nil
}

func validateTargetPort(raw string) error {
	if raw == "" {
		return errors.New("must not be empty")
	}
	if isAllDigits(raw) {
		if len(raw) > 1 && raw[0] == '0' {
			return fmt.Errorf("%q must not have leading zeros", raw)
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("%q must be a port number between 1 and 65535", raw)
		}
		return nil
	}
	if !isValidPortName(raw) {
		return fmt.Errorf("%q must be a valid port number or IANA port name", raw)
	}
	return nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validateSelector(sel map[string]string) error {
	if len(sel) == 0 {
		return errors.New("selector must not be empty")
	}
	for k, v := range sel {
		if !isValidK8sLabelKey(k) {
			return fmt.Errorf("selector key %q is not a valid Kubernetes label key", k)
		}
		if !isValidK8sLabelValue(v) {
			return fmt.Errorf("selector value %q for key %q is not a valid Kubernetes label value", v, k)
		}
	}
	return nil
}

func validateAllowedPeerCIDRs(cidrs []string, vpnPrefix netip.Prefix) error {
	if len(cidrs) == 0 {
		return errors.New("allowedPeerCIDRs must not be empty")
	}
	seen := make(map[netip.Prefix]struct{}, len(cidrs))
	netAddr := vpnPrefix.Addr()
	bcastAddr := broadcastIPv4(vpnPrefix)

	for i, raw := range cidrs {
		p, err := parseUsableIPv4Prefix(raw, 32)
		if err != nil {
			return fmt.Errorf("allowedPeerCIDRs[%d]: %w", i, err)
		}
		if !prefixContains(vpnPrefix, p) {
			return fmt.Errorf("allowedPeerCIDRs[%d] (%s) must be contained within network.vpnCIDR (%s)", i, p, vpnPrefix)
		}
		if p.Bits() == 32 && (p.Addr() == netAddr || p.Addr() == bcastAddr) {
			return fmt.Errorf("allowedPeerCIDRs[%d] (%s) cannot target network or broadcast address", i, p)
		}
		if _, dup := seen[p]; dup {
			return fmt.Errorf("allowedPeerCIDRs[%d] (%s) is duplicated", i, p)
		}
		seen[p] = struct{}{}
	}
	return nil
}

func validateAllowedUpstreamDNSZones(zones []string, privateDomain string) error {
	seen := make(map[string]struct{}, len(zones))
	for i, zone := range zones {
		if !isValidMultiLabelDomain(zone) {
			return fmt.Errorf("network.allowedUpstreamDNSZones[%d] %q must be a valid multi-label DNS zone suffix", i, zone)
		}
		if zone == privateDomain || strings.HasSuffix(zone, "."+privateDomain) ||
			zone == "cluster.local" || strings.HasSuffix(zone, ".cluster.local") {
			return fmt.Errorf("network.allowedUpstreamDNSZones[%d] %q must not forward internal cluster domains", i, zone)
		}
		if _, dup := seen[zone]; dup {
			return fmt.Errorf("network.allowedUpstreamDNSZones[%d] %q is duplicated", i, zone)
		}
		seen[zone] = struct{}{}
	}
	return nil
}

func validatePrivateDomain(domain string) error {
	if !isValidMultiLabelDomain(domain) {
		return fmt.Errorf("pki.privateDomain %q must be a valid multi-label DNS domain", domain)
	}
	if domain == "cluster.local" || strings.HasSuffix(domain, ".cluster.local") {
		return fmt.Errorf("pki.privateDomain %q must not use cluster.local", domain)
	}
	return nil
}

func validatePKI(pki *PKISpec, vipPool netip.Prefix, svcs []ExposedServiceSpec) error {
	if len(pki.PermittedIPRanges) == 0 {
		return errors.New("pki.permittedIPRanges must not be empty")
	}
	ranges := make([]netip.Prefix, 0, len(pki.PermittedIPRanges))
	seen := make(map[netip.Prefix]struct{}, len(pki.PermittedIPRanges))
	for i, raw := range pki.PermittedIPRanges {
		p, err := parseUsableIPv4Prefix(raw, 32)
		if err != nil {
			return fmt.Errorf("pki.permittedIPRanges[%d]: %w", i, err)
		}
		if !prefixContains(vipPool, p) {
			return fmt.Errorf("pki.permittedIPRanges[%d] (%s) must be contained within network.vipPoolCIDR (%s)", i, p, vipPool)
		}
		if _, dup := seen[p]; dup {
			return fmt.Errorf("pki.permittedIPRanges[%d] (%s) is duplicated", i, p)
		}
		seen[p] = struct{}{}
		ranges = append(ranges, p)
	}
	for _, svc := range svcs {
		vip := netip.MustParseAddr(svc.VIP)
		if !anyPrefixContainsAddr(ranges, vip) {
			return fmt.Errorf("pki.permittedIPRanges does not cover exposedServices[%q].vip (%s)", svc.Name, vip)
		}
	}
	return nil
}

func validatePrefixDisjointness(named []namedPrefix) error {
	for i := range named {
		for j := i + 1; j < len(named); j++ {
			if named[i].prefix.Overlaps(named[j].prefix) {
				return fmt.Errorf("%s (%s) overlaps %s (%s)",
					named[i].name, named[i].prefix, named[j].name, named[j].prefix)
			}
		}
	}
	return nil
}

func validateNoSecrets(s *ClusterSpec) error {
	for _, f := range collectSpecFields(s) {
		if err := checkFieldForSecrets(f.name, f.value); err != nil {
			return err
		}
	}
	return nil
}

func collectSpecFields(s *ClusterSpec) []namedField {
	fields := []namedField{
		{name: "apiVersion", value: s.APIVersion},
		{name: "kind", value: s.Kind},
		{name: "metadata.name", value: s.Metadata.Name},
		{name: "vm.macAddress", value: s.VM.MACAddress},
		{name: "vm.ubuntuReleaseDate", value: s.VM.UbuntuReleaseDate},
		{name: "vm.snapshotURL", value: s.VM.SnapshotURL},
		{name: "vm.vfkitPath", value: s.VM.VFKitPath},
		{name: "vm.vfkitSHA256", value: s.VM.VFKitSHA256},
		{name: "kubernetes.versions.k3s", value: s.Kubernetes.Versions.K3s},
		{name: "kubernetes.versions.cilium", value: s.Kubernetes.Versions.Cilium},
		{name: "kubernetes.versions.coreDNS", value: s.Kubernetes.Versions.CoreDNS},
		{name: "kubernetes.versions.localPathProvisioner", value: s.Kubernetes.Versions.LocalPathProvisioner},
		{name: "kubernetes.versions.localPathHelperImage", value: s.Kubernetes.Versions.LocalPathHelperImage},
		{name: "kubernetes.podCIDR", value: s.Kubernetes.PodCIDR},
		{name: "kubernetes.serviceCIDR", value: s.Kubernetes.ServiceCIDR},
		{name: "network.profile", value: s.Network.Profile},
		{name: "network.vpnCIDR", value: s.Network.VPNCIDR},
		{name: "network.vipPoolCIDR", value: s.Network.VIPPoolCIDR},
		{name: "network.lanCIDR", value: s.Network.LANCIDR},
		{name: "pki.privateDomain", value: s.PKI.PrivateDomain},
	}
	fields = appendSliceFields(fields, s)
	return fields
}

func appendSliceFields(fields []namedField, s *ClusterSpec) []namedField {
	for i, vol := range s.Kubernetes.LocalVolumes {
		prefix := "kubernetes.localVolumes[" + strconv.Itoa(i) + "]"
		fields = append(fields, namedField{name: prefix + ".name", value: vol.Name},
			namedField{name: prefix + ".mountPath", value: vol.MountPath})
		for j, opt := range vol.MountOptions {
			fields = append(fields, namedField{name: prefix + ".mountOptions[" + strconv.Itoa(j) + "]", value: opt})
		}
	}
	for i, psa := range s.Security.NamespacePSA {
		prefix := "security.namespacePSA[" + strconv.Itoa(i) + "]"
		fields = append(fields, namedField{name: prefix + ".name", value: psa.Name},
			namedField{name: prefix + ".enforce", value: psa.Enforce},
			namedField{name: prefix + ".warn", value: psa.Warn},
			namedField{name: prefix + ".audit", value: psa.Audit})
	}
	for i, ns := range s.Security.PolicyLock.ExtraNamespaces {
		fields = append(fields, namedField{name: "security.policyLock.extraNamespaces[" + strconv.Itoa(i) + "]", value: ns})
	}
	for i, subj := range s.Security.PolicyLock.AllowedSubjects {
		fields = append(fields, namedField{name: "security.policyLock.allowedSubjects[" + strconv.Itoa(i) + "]", value: subj})
	}
	for i, prof := range s.Security.AppArmorUsernsProfiles {
		fields = append(fields, namedField{name: "security.appArmorUsernsProfiles[" + strconv.Itoa(i) + "]", value: prof})
	}
	fields = appendNetworkSliceFields(fields, &s.Network)
	for i, r := range s.PKI.PermittedIPRanges {
		fields = append(fields, namedField{name: "pki.permittedIPRanges[" + strconv.Itoa(i) + "]", value: r})
	}
	return fields
}

func appendNetworkSliceFields(fields []namedField, n *NetworkSpec) []namedField {
	for i, peer := range n.Peers {
		prefix := "network.peers[" + strconv.Itoa(i) + "]"
		fields = append(fields, namedField{name: prefix + ".name", value: peer.Name},
			namedField{name: prefix + ".publicKey", value: peer.PublicKey},
			namedField{name: prefix + ".address", value: peer.Address})
	}
	for i, svc := range n.ExposedServices {
		prefix := "network.exposedServices[" + strconv.Itoa(i) + "]"
		fields = append(fields,
			namedField{name: prefix + ".name", value: svc.Name},
			namedField{name: prefix + ".vip", value: svc.VIP},
			namedField{name: prefix + ".backendNamespace", value: svc.BackendNamespace},
			namedField{name: prefix + ".backendServiceAccount", value: svc.BackendServiceAccount},
			namedField{name: prefix + ".dnsName", value: svc.DNSName},
			namedField{name: prefix + ".tlsSecretRef", value: svc.TLSSecretRef},
		)
		for j, p := range svc.Ports {
			pPrefix := prefix + ".ports[" + strconv.Itoa(j) + "]"
			fields = append(fields, namedField{name: pPrefix + ".name", value: p.Name},
				namedField{name: pPrefix + ".targetPort", value: p.TargetPort},
				namedField{name: pPrefix + ".protocol", value: p.Protocol})
		}
		for k, v := range svc.Selector {
			fields = append(fields, namedField{name: prefix + ".selector.key", value: k},
				namedField{name: prefix + ".selector[" + k + "]", value: v})
		}
		for j, cidr := range svc.AllowedPeerCIDRs {
			fields = append(fields, namedField{name: prefix + ".allowedPeerCIDRs[" + strconv.Itoa(j) + "]", value: cidr})
		}
	}
	for i, z := range n.AllowedUpstreamDNSZones {
		fields = append(fields, namedField{name: "network.allowedUpstreamDNSZones[" + strconv.Itoa(i) + "]", value: z})
	}
	return fields
}

func checkFieldForSecrets(field, val string) error {
	if val == "" {
		return nil
	}
	upper := strings.ToUpper(val)
	markers := []string{
		"-----BEGIN ",
		"BEGIN PRIVATE KEY",
		"BEGIN RSA",
		"BEGIN OPENSSH",
		"PRIVATE KEY",
		"AGE-SECRET-KEY-",
	}
	for _, marker := range markers {
		if strings.Contains(upper, marker) {
			return fmt.Errorf("%s contains forbidden key or PEM material", field)
		}
	}
	if hasURLUserinfo(val) {
		return fmt.Errorf("%s contains forbidden URL userinfo credentials", field)
	}
	return nil
}

func hasURLUserinfo(val string) bool {
	_, rest, ok := strings.Cut(val, "://")
	if !ok {
		return false
	}
	authority, _, _ := strings.Cut(rest, "/")
	return strings.Contains(authority, "@")
}

var reservedIPv4Prefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

const minIPv4PrefixBits = 8

func parseUsableIPv4Prefix(raw string, maxBits int) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a valid CIDR: %w", raw, err)
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%q must be an IPv4 CIDR", raw)
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("%q must be canonical with zero host bits (%s)", raw, p.Masked())
	}
	if p.Bits() < minIPv4PrefixBits || p.Bits() > maxBits {
		return netip.Prefix{}, fmt.Errorf("%q prefix length /%d must be between /%d and /%d", raw, p.Bits(), minIPv4PrefixBits, maxBits)
	}
	for _, reserved := range reservedIPv4Prefixes {
		if p.Overlaps(reserved) {
			return netip.Prefix{}, fmt.Errorf("%q overlaps reserved range %s", raw, reserved)
		}
	}
	return p, nil
}

func parseRFC1918Prefix(raw string, maxBits int) (netip.Prefix, error) {
	p, err := parseUsableIPv4Prefix(raw, maxBits)
	if err != nil {
		return netip.Prefix{}, err
	}
	if !isRFC1918Prefix(p) {
		return netip.Prefix{}, fmt.Errorf("%q must be within RFC 1918 private address space", raw)
	}
	return p, nil
}

func parseVPNPrefix(raw string) (netip.Prefix, error) {
	p, err := parseRFC1918Prefix(raw, 24)
	if err != nil {
		return netip.Prefix{}, err
	}
	if p.Bits() != 24 {
		return netip.Prefix{}, fmt.Errorf("%q must be an exact /24 RFC 1918 prefix", raw)
	}
	return p, nil
}

func isRFC1918Prefix(p netip.Prefix) bool {
	for _, r := range rfc1918Prefixes {
		if prefixContains(r, p) {
			return true
		}
	}
	return false
}

func prefixContains(outer, inner netip.Prefix) bool {
	return outer.Contains(inner.Addr()) && inner.Bits() >= outer.Bits()
}

func anyPrefixContainsAddr(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func broadcastIPv4(prefix netip.Prefix) netip.Addr {
	base := prefix.Masked().Addr().As4()
	hostMask := uint32(0)
	if prefix.Bits() < 32 {
		hostMask = uint32(0xffffffff) >> prefix.Bits()
	}
	val := binary.BigEndian.Uint32(base[:]) | hostMask
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], val)
	return netip.AddrFrom4(out)
}

func isDNS1123Label(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlphaNum {
			continue
		}
		if c == '-' && i > 0 && i < len(s)-1 {
			continue
		}
		return false
	}
	return true
}

func isDNS1123Subdomain(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if !isDNS1123Label(label) {
			return false
		}
	}
	return true
}

func isValidMultiLabelDomain(s string) bool {
	if !strings.Contains(s, ".") {
		return false
	}
	return isDNS1123Subdomain(s)
}

func isStrictSubdomain(fqdn, domain string) bool {
	if !isDNS1123Subdomain(fqdn) {
		return false
	}
	suffix := "." + domain
	return len(fqdn) > len(suffix) && strings.HasSuffix(fqdn, suffix)
}

func isValidPortName(s string) bool {
	if len(s) == 0 || len(s) > 15 || !isDNS1123Label(s) {
		return false
	}
	hasAlpha := false
	for i := range len(s) {
		if s[i] >= 'a' && s[i] <= 'z' {
			hasAlpha = true
		}
		if i > 0 && s[i] == '-' && s[i-1] == '-' {
			return false
		}
	}
	return hasAlpha
}

func isCleanAbsPath(p string) bool {
	if p == "" || p == "/" || !strings.HasPrefix(p, "/") {
		return false
	}
	if strings.ContainsAny(p, " \t\r\n\x00") {
		return false
	}
	return filepath.Clean(p) == p
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isValidPolicySubject(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	switch s {
	case "system:anonymous",
		"system:unauthenticated",
		"system:authenticated",
		"system:masters",
		"system:serviceaccounts",
		"*":
		return false
	}
	for i := range len(s) {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == ':' || c == '.' || c == '_' || c == '/' || c == '@' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func isValidProfileName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if isAlphaNum {
			continue
		}
		if i > 0 && (c == '.' || c == '_' || c == '-') {
			continue
		}
		return false
	}
	return true
}

func isValidK8sLabelKey(k string) bool {
	if k == "" {
		return false
	}
	prefix, name, hasSlash := strings.Cut(k, "/")
	if !hasSlash {
		return isValidK8sLabelSegment(k)
	}
	if prefix == "" || name == "" || !isDNS1123Subdomain(prefix) {
		return false
	}
	return isValidK8sLabelSegment(name)
}

func isValidK8sLabelValue(v string) bool {
	if v == "" {
		return true
	}
	return isValidK8sLabelSegment(v)
}

func isValidK8sLabelSegment(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if isAlphaNum {
			continue
		}
		if i > 0 && i < len(s)-1 && (c == '-' || c == '_' || c == '.') {
			continue
		}
		return false
	}
	return true
}
