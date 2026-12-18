// Package config defines, loads, validates, and canonically serializes the
// closed berth.io/v1alpha1 ClusterSpec schema.
package config

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"

	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

const (
	// APIVersion is the sole supported ClusterSpec schema version.
	APIVersion = "berth.io/v1alpha1"
	// Kind is the sole supported ClusterSpec document kind.
	Kind = "ClusterSpec"

	// ProfileLANOnly restricts WireGuard ingress to the configured LAN CIDR.
	ProfileLANOnly = "lan-only"
	// ProfileRoamingWG enables roaming WireGuard ingress with a conservative MTU.
	ProfileRoamingWG = "roaming-wg"

	// PSALevelPrivileged allows unrestricted pods in a namespace.
	PSALevelPrivileged = "privileged"
	// PSALevelBaseline enforces the Kubernetes Baseline Pod Security Standard.
	PSALevelBaseline = "baseline"
	// PSALevelRestricted enforces the Kubernetes Restricted Pod Security Standard.
	PSALevelRestricted = "restricted"

	// DefaultCPUs is the default guest vCPU allocation.
	DefaultCPUs = 6
	// MinCPUs is the minimum allowed guest vCPU allocation.
	MinCPUs = 2
	// MaxCPUs is the maximum allowed guest vCPU allocation.
	MaxCPUs = 64

	// DefaultMemoryMiB is the default guest RAM allocation (10 GiB).
	DefaultMemoryMiB = 10240
	// MinMemoryMiB is the minimum allowed guest RAM allocation (2 GiB).
	MinMemoryMiB = 2048
	// MaxMemoryMiB is the maximum allowed guest RAM allocation (128 GiB).
	MaxMemoryMiB = 131072

	// DefaultRootDiskGiB is the default sparse root disk capacity.
	DefaultRootDiskGiB = 80
	// MinRootDiskGiB is the minimum allowed root disk capacity.
	MinRootDiskGiB = 20
	// MaxRootDiskGiB is the maximum allowed root disk capacity.
	MaxRootDiskGiB = 2048

	// MinLocalVolumeGiB is the minimum size of an attached local volume disk.
	MinLocalVolumeGiB = 1
	// MaxLocalVolumeGiB is the maximum size of an attached local volume disk.
	MaxLocalVolumeGiB = 2048

	// DefaultVFKitPath is the default root-owned hypervisor binary path.
	DefaultVFKitPath = "/usr/local/bin/vfkit"
	// DefaultPodCIDR is the default Kubernetes pod CIDR.
	DefaultPodCIDR = "10.42.0.0/16"
	// DefaultServiceCIDR is the default Kubernetes service CIDR.
	DefaultServiceCIDR = "10.43.0.0/16"
	// DefaultVPNCIDR is the default WireGuard transport CIDR.
	DefaultVPNCIDR = "10.99.0.0/24"
	// DefaultVIPPoolCIDR is the default Cilium LB-IPAM VIP pool CIDR.
	DefaultVIPPoolCIDR = "10.99.1.0/24"
	// DefaultPrivateDomain is the default private cluster DNS suffix.
	DefaultPrivateDomain = "cluster.internal"
	// DefaultVolumesRoot is the guest mount root for local volume disks.
	DefaultVolumesRoot = "/var/lib/berth/volumes"

	// DefaultLANMTU is the WireGuard MTU for ProfileLANOnly.
	DefaultLANMTU = 1420
	// DefaultRoamingMTU is the WireGuard MTU for ProfileRoamingWG.
	DefaultRoamingMTU = 1280

	// DefaultUbuntuReleaseDate is the Candidate Tuple Freeze Ubuntu 24.04 release pin.
	DefaultUbuntuReleaseDate = "20261201"
	// DefaultK3sVersion is the Candidate Tuple Freeze k3s version pin.
	DefaultK3sVersion = "v1.37.3+k3s1"
	// DefaultCiliumVersion is the Candidate Tuple Freeze Cilium version pin.
	DefaultCiliumVersion = "v1.20.5"
	// DefaultCoreDNSVersion is the Candidate Tuple Freeze CoreDNS version pin.
	DefaultCoreDNSVersion = "1.12.1"
	// DefaultLocalPathVersion is the Candidate Tuple Freeze local-path-provisioner pin.
	DefaultLocalPathVersion = "v0.0.31"

	maxSpecBytes    = 1 << 20
	guestVPNOffset  = 1
	hostVPNOffset   = 254
	clusterDNSIndex = 10
)

// ClusterSpec is the closed top-level configuration contract for berth.
type ClusterSpec struct {
	APIVersion string         `yaml:"apiVersion" json:"apiVersion"`
	Kind       string         `yaml:"kind" json:"kind"`
	Metadata   MetadataSpec   `yaml:"metadata" json:"metadata"`
	VM         VMSpec         `yaml:"vm" json:"vm"`
	Kubernetes KubernetesSpec `yaml:"kubernetes" json:"kubernetes"`
	Security   SecuritySpec   `yaml:"security" json:"security"`
	Network    NetworkSpec    `yaml:"network" json:"network"`
	PKI        PKISpec        `yaml:"pki" json:"pki"`
}

// MetadataSpec identifies the cluster instance.
type MetadataSpec struct {
	Name string `yaml:"name" json:"name"`
}

// VMSpec configures the single-NIC vfkit guest virtual machine.
type VMSpec struct {
	CPUs              int    `yaml:"cpus" json:"cpus"`
	MemoryMiB         int    `yaml:"memoryMiB" json:"memoryMiB"`
	RootDiskGiB       int    `yaml:"rootDiskGiB" json:"rootDiskGiB"`
	MACAddress        string `yaml:"macAddress" json:"macAddress"`
	UbuntuReleaseDate string `yaml:"ubuntuReleaseDate" json:"ubuntuReleaseDate"`
	SnapshotURL       string `yaml:"snapshotURL,omitempty" json:"snapshotURL,omitempty"`
	VFKitPath         string `yaml:"vfkitPath" json:"vfkitPath"`
	VFKitSHA256       string `yaml:"vfkitSHA256,omitempty" json:"vfkitSHA256,omitempty"`
}

// KubernetesSpec configures k3s, pinned component versions, cluster CIDRs, and local disks.
type KubernetesSpec struct {
	Versions     VersionTuple      `yaml:"versions" json:"versions"`
	PodCIDR      string            `yaml:"podCIDR" json:"podCIDR"`
	ServiceCIDR  string            `yaml:"serviceCIDR" json:"serviceCIDR"`
	LocalVolumes []LocalVolumeSpec `yaml:"localVolumes,omitempty" json:"localVolumes,omitempty"`
}

// VersionTuple pins every core cluster component version explicitly.
type VersionTuple struct {
	K3s                  string `yaml:"k3s" json:"k3s"`
	Cilium               string `yaml:"cilium" json:"cilium"`
	CoreDNS              string `yaml:"coreDNS" json:"coreDNS"`
	LocalPathProvisioner string `yaml:"localPathProvisioner" json:"localPathProvisioner"`
	LocalPathHelperImage string `yaml:"localPathHelperImage,omitempty" json:"localPathHelperImage,omitempty"`
}

// LocalVolumeSpec defines a dedicated virtio-blk data disk mounted in the guest.
type LocalVolumeSpec struct {
	Name         string   `yaml:"name" json:"name"`
	SizeGiB      int      `yaml:"sizeGiB" json:"sizeGiB"`
	MountOptions []string `yaml:"mountOptions,omitempty" json:"mountOptions,omitempty"`
	MountPath    string   `yaml:"mountPath,omitempty" json:"mountPath,omitempty"`
}

// SecuritySpec defines namespace Pod Security Admission, policy locks, and guest AppArmor hooks.
type SecuritySpec struct {
	NamespacePSA           []NamespacePSASpec `yaml:"namespacePSA,omitempty" json:"namespacePSA,omitempty"`
	PolicyLock             PolicyLockSpec     `yaml:"policyLock,omitempty" json:"policyLock,omitempty"`
	AppArmorUsernsProfiles []string           `yaml:"appArmorUsernsProfiles,omitempty" json:"appArmorUsernsProfiles,omitempty"`
}

// NamespacePSASpec defines explicit Pod Security Admission labels for a namespace.
type NamespacePSASpec struct {
	Name    string `yaml:"name" json:"name"`
	Enforce string `yaml:"enforce" json:"enforce"`
	Warn    string `yaml:"warn,omitempty" json:"warn,omitempty"`
	Audit   string `yaml:"audit,omitempty" json:"audit,omitempty"`
}

// PolicyLockSpec configures extra locked namespaces and allowed subjects for berth-policy-lock.
type PolicyLockSpec struct {
	ExtraNamespaces []string `yaml:"extraNamespaces,omitempty" json:"extraNamespaces,omitempty"`
	AllowedSubjects []string `yaml:"allowedSubjects,omitempty" json:"allowedSubjects,omitempty"`
}

// NetworkSpec configures WireGuard transport, VIP exposure, upstream DNS zones, and CNI knobs.
type NetworkSpec struct {
	Profile                 string               `yaml:"profile" json:"profile"`
	VPNCIDR                 string               `yaml:"vpnCIDR" json:"vpnCIDR"`
	VIPPoolCIDR             string               `yaml:"vipPoolCIDR" json:"vipPoolCIDR"`
	LANCIDR                 string               `yaml:"lanCIDR" json:"lanCIDR"`
	Peers                   []PeerSpec           `yaml:"peers,omitempty" json:"peers,omitempty"`
	ExposedServices         []ExposedServiceSpec `yaml:"exposedServices,omitempty" json:"exposedServices,omitempty"`
	AllowedUpstreamDNSZones []string             `yaml:"allowedUpstreamDNSZones,omitempty" json:"allowedUpstreamDNSZones,omitempty"`
	CNI                     CNISpec              `yaml:"cni,omitempty" json:"cni,omitempty"`
}

// CNISpec exposes generic CNI behavioral toggles.
type CNISpec struct {
	SocketLBHostNamespaceOnly bool `yaml:"socketLBHostNamespaceOnly,omitempty" json:"socketLBHostNamespaceOnly,omitempty"`
}

// PeerSpec defines an enrolled WireGuard peer without any private key material.
type PeerSpec struct {
	Name      string `yaml:"name" json:"name"`
	PublicKey string `yaml:"publicKey" json:"publicKey"`
	Address   string `yaml:"address" json:"address"`
}

// ExposedServiceSpec declares a single VIP-exposed service validated by admission policy.
type ExposedServiceSpec struct {
	Name                  string            `yaml:"name" json:"name"`
	VIP                   string            `yaml:"vip" json:"vip"`
	Ports                 []ServicePortSpec `yaml:"ports" json:"ports"`
	Selector              map[string]string `yaml:"selector" json:"selector"`
	BackendNamespace      string            `yaml:"backendNamespace" json:"backendNamespace"`
	BackendServiceAccount string            `yaml:"backendServiceAccount" json:"backendServiceAccount"`
	DNSName               string            `yaml:"dnsName" json:"dnsName"`
	AllowedPeerCIDRs      []string          `yaml:"allowedPeerCIDRs" json:"allowedPeerCIDRs"`
	TLSSecretRef          string            `yaml:"tlsSecretRef,omitempty" json:"tlsSecretRef,omitempty"`
}

// ServicePortSpec declares an exposed service port and backend targetPort mapping.
type ServicePortSpec struct {
	Name       string `yaml:"name,omitempty" json:"name,omitempty"`
	Port       int    `yaml:"port" json:"port"`
	TargetPort string `yaml:"targetPort,omitempty" json:"targetPort,omitempty"`
	Protocol   string `yaml:"protocol,omitempty" json:"protocol,omitempty"`
}

// PKISpec defines the private DNS domain and name-constrained IP ranges for the edge CA.
type PKISpec struct {
	PrivateDomain     string   `yaml:"privateDomain" json:"privateDomain"`
	PermittedIPRanges []string `yaml:"permittedIPRanges,omitempty" json:"permittedIPRanges,omitempty"`
}

// DefaultSpec returns a valid baseline ClusterSpec populated with synthetic addresses
// and Candidate Tuple Freeze defaults.
func DefaultSpec() ClusterSpec {
	spec := ClusterSpec{
		APIVersion: APIVersion,
		Kind:       Kind,
		Metadata: MetadataSpec{
			Name: "berth",
		},
		VM: VMSpec{
			MACAddress:        "52:54:00:0a:0b:0c",
			UbuntuReleaseDate: DefaultUbuntuReleaseDate,
		},
		Kubernetes: KubernetesSpec{
			Versions: VersionTuple{
				K3s:                  DefaultK3sVersion,
				Cilium:               DefaultCiliumVersion,
				CoreDNS:              DefaultCoreDNSVersion,
				LocalPathProvisioner: DefaultLocalPathVersion,
			},
		},
		Network: NetworkSpec{
			LANCIDR: "192.0.2.0/24",
		},
	}
	spec.ApplyDefaults()
	return spec
}

// ApplyDefaults populates optional omitted fields in place without mutating explicit values.
func (s *ClusterSpec) ApplyDefaults() {
	if s.VM.CPUs == 0 {
		s.VM.CPUs = DefaultCPUs
	}
	if s.VM.MemoryMiB == 0 {
		s.VM.MemoryMiB = DefaultMemoryMiB
	}
	if s.VM.RootDiskGiB == 0 {
		s.VM.RootDiskGiB = DefaultRootDiskGiB
	}
	if s.VM.VFKitPath == "" {
		s.VM.VFKitPath = DefaultVFKitPath
	}
	if s.Kubernetes.PodCIDR == "" {
		s.Kubernetes.PodCIDR = DefaultPodCIDR
	}
	if s.Kubernetes.ServiceCIDR == "" {
		s.Kubernetes.ServiceCIDR = DefaultServiceCIDR
	}
	applyVolumeDefaults(s.Kubernetes.LocalVolumes)
	applySecurityDefaults(&s.Security)
	applyNetworkDefaults(&s.Network)
	if s.PKI.PrivateDomain == "" {
		s.PKI.PrivateDomain = DefaultPrivateDomain
	}
	if len(s.PKI.PermittedIPRanges) == 0 && s.Network.VIPPoolCIDR != "" {
		s.PKI.PermittedIPRanges = []string{s.Network.VIPPoolCIDR}
	}
}

func applyVolumeDefaults(vols []LocalVolumeSpec) {
	for i := range vols {
		if len(vols[i].MountOptions) == 0 {
			vols[i].MountOptions = []string{"nodev", "nosuid", "noexec"}
		}
		if vols[i].MountPath == "" && vols[i].Name != "" {
			vols[i].MountPath = DefaultVolumesRoot + "/" + vols[i].Name
		}
	}
}

func applySecurityDefaults(sec *SecuritySpec) {
	for i := range sec.NamespacePSA {
		if sec.NamespacePSA[i].Warn == "" {
			sec.NamespacePSA[i].Warn = PSALevelRestricted
		}
		if sec.NamespacePSA[i].Audit == "" {
			sec.NamespacePSA[i].Audit = PSALevelRestricted
		}
	}
}

func applyNetworkDefaults(netSpec *NetworkSpec) {
	if netSpec.Profile == "" {
		netSpec.Profile = ProfileLANOnly
	}
	if netSpec.VPNCIDR == "" {
		netSpec.VPNCIDR = DefaultVPNCIDR
	}
	if netSpec.VIPPoolCIDR == "" {
		netSpec.VIPPoolCIDR = DefaultVIPPoolCIDR
	}
	for i := range netSpec.ExposedServices {
		for j := range netSpec.ExposedServices[i].Ports {
			p := &netSpec.ExposedServices[i].Ports[j]
			if p.Protocol == "" {
				p.Protocol = "TCP"
			}
			if p.TargetPort == "" && p.Port >= 1 && p.Port <= 65535 {
				p.TargetPort = strconv.Itoa(p.Port)
			}
		}
	}
}

// LoadFile reads a regular non-symlink YAML or JSON ClusterSpec file, applies defaults,
// and validates it strictly.
func LoadFile(path string) (*ClusterSpec, error) {
	return loadFile(path, false)
}

// LoadPersisted reads a persisted ClusterSpec file (such as /var/db/berth/cluster-spec.json)
// without following symlinks, verifying on the open file descriptor that it is a regular file
// with mode 0600 or stricter (no group/other bits) and owned by root when running as euid 0.
func LoadPersisted(path string) (*ClusterSpec, error) {
	return loadFile(path, true)
}

func loadFile(path string, persisted bool) (*ClusterSpec, error) {
	if path == "" {
		return nil, errors.New("cluster spec path must not be empty")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open cluster spec %q: %w", path, err)
	}
	if fd < 0 {
		return nil, fmt.Errorf("open cluster spec %q: invalid file descriptor", path)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat cluster spec %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("cluster spec %q must be a regular file", path)
	}
	if persisted {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return nil, fmt.Errorf("fstat cluster spec %q: %w", path, err)
		}
		if err := validatePersistedCustody(path, info.Mode().Perm(), st.Uid, os.Geteuid()); err != nil {
			return nil, err
		}
	}

	data, err := io.ReadAll(io.LimitReader(f, maxSpecBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read cluster spec %q: %w", path, err)
	}
	if len(data) > maxSpecBytes {
		return nil, fmt.Errorf("cluster spec %q exceeds %d bytes", path, maxSpecBytes)
	}
	return LoadBytes(data)
}

func validatePersistedCustody(path string, perm os.FileMode, uid uint32, euid int) error {
	if perm&0o077 != 0 {
		return fmt.Errorf("persisted cluster spec %q has permissive mode %04o (must be 0600 or stricter)", path, perm)
	}
	if euid == 0 && uid != 0 {
		return fmt.Errorf("persisted cluster spec %q is owned by uid %d (must be uid 0)", path, uid)
	}
	return nil
}

// LoadBytes decodes YAML or JSON bytes with strict unknown-field and trailing-document
// rejection, applies defaults, and validates the resulting ClusterSpec.
func LoadBytes(data []byte) (*ClusterSpec, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("cluster spec is empty")
	}

	var spec ClusterSpec
	if trimmed[0] == '{' {
		if err := decodeStrictJSON(trimmed, &spec); err != nil {
			return nil, err
		}
	} else {
		if err := decodeStrictYAML(trimmed, &spec); err != nil {
			return nil, err
		}
	}

	spec.ApplyDefaults()
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return &spec, nil
}

func decodeStrictJSON(data []byte, out *ClusterSpec) error {
	// Validate RFC 8259 JSON syntax and single-object framing first, then decode via
	// yaml.v3 KnownFields(true) so case-folded keys and duplicate JSON keys are rejected.
	dec := json.NewDecoder(bytes.NewReader(data))
	var syntaxCheck any
	if err := dec.Decode(&syntaxCheck); err != nil {
		return fmt.Errorf("decode JSON cluster spec: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON content after cluster spec")
	}
	if err := decodeStrictYAML(data, out); err != nil {
		return fmt.Errorf("decode JSON cluster spec: %w", err)
	}
	return nil
}

func decodeStrictYAML(data []byte, out *ClusterSpec) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("decode YAML cluster spec: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing YAML document after cluster spec")
	}
	return nil
}

// MarshalCanonicalJSON validates the spec and returns deterministic indented JSON
// suitable for persisting to /var/db/berth/cluster-spec.json.
func (s *ClusterSpec) MarshalCanonicalJSON() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("cannot marshal invalid cluster spec: %w", err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(s); err != nil {
		return nil, fmt.Errorf("encode canonical JSON: %w", err)
	}
	return buf.Bytes(), nil
}

// GuestVPNIP returns the guest WireGuard IP (.1 inside Network.VPNCIDR).
func (s *ClusterSpec) GuestVPNIP() (netip.Addr, error) {
	prefix, err := parseVPNPrefix(s.Network.VPNCIDR)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("network.vpnCIDR: %w", err)
	}
	return addIPv4Offset(prefix, guestVPNOffset)
}

// HostVPNIP returns the host operator WireGuard IP (.254 inside Network.VPNCIDR).
func (s *ClusterSpec) HostVPNIP() (netip.Addr, error) {
	prefix, err := parseVPNPrefix(s.Network.VPNCIDR)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("network.vpnCIDR: %w", err)
	}
	return addIPv4Offset(prefix, hostVPNOffset)
}

// ClusterDNSIP returns the kube-dns Service ClusterIP (.10 inside Kubernetes.ServiceCIDR).
func (s *ClusterSpec) ClusterDNSIP() (netip.Addr, error) {
	prefix, err := parseRFC1918Prefix(s.Kubernetes.ServiceCIDR, 24)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("kubernetes.serviceCIDR: %w", err)
	}
	return addIPv4Offset(prefix, clusterDNSIndex)
}

// WireGuardMTU returns the WireGuard interface MTU for the configured network profile.
func (s *ClusterSpec) WireGuardMTU() int {
	if s.Network.Profile == ProfileRoamingWG {
		return DefaultRoamingMTU
	}
	return DefaultLANMTU
}

// EffectiveVolumeMountPath returns the resolved guest mount path for a local volume.
func EffectiveVolumeMountPath(vol LocalVolumeSpec) string {
	if vol.MountPath != "" {
		return vol.MountPath
	}
	return DefaultVolumesRoot + "/" + vol.Name
}

func addIPv4Offset(prefix netip.Prefix, offset uint32) (netip.Addr, error) {
	base := prefix.Masked().Addr().As4()
	val := binary.BigEndian.Uint32(base[:]) + offset
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], val)
	addr := netip.AddrFrom4(out)
	if !prefix.Contains(addr) || addr == prefix.Masked().Addr() || addr == broadcastIPv4(prefix) {
		return netip.Addr{}, fmt.Errorf("offset +%d is outside usable host range of %s", offset, prefix)
	}
	return addr, nil
}
