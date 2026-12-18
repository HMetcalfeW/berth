package config

import (
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateMAC(t *testing.T) {
	validCases := []struct {
		name string
		in   string
		want string
	}{
		{name: "lowercase unicast with low octets", in: "52:54:00:0a:0b:0c", want: "52:54:00:0a:0b:0c"},
		{name: "uppercase normalized to lowercase", in: "52:54:00:0A:0B:0C", want: "52:54:00:0a:0b:0c"},
		{name: "globally unique unicast", in: "02:11:22:33:44:55", want: "02:11:22:33:44:55"},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			got, err := ValidateMAC(tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	invalidCases := []struct {
		name    string
		in      string
		wantErr string
	}{
		{name: "empty", in: "", wantErr: "6 colon-separated"},
		{name: "dash separated", in: "52-54-00-0a-0b-0c", wantErr: "6 colon-separated"},
		{name: "too few octets", in: "52:54:00:0a:0b", wantErr: "6 colon-separated"},
		{name: "unpadded octet", in: "52:54:0:a:b:c", wantErr: "2 hex digits"},
		{name: "invalid hex", in: "52:54:00:zz:0b:0c", wantErr: "invalid hex"},
		{name: "all zeros", in: "00:00:00:00:00:00", wantErr: "all zeros"},
		{name: "multicast ipv4", in: "01:00:5e:00:00:01", wantErr: "unicast"},
		{name: "multicast ipv6", in: "33:33:00:00:00:01", wantErr: "unicast"},
		{name: "broadcast", in: "ff:ff:ff:ff:ff:ff", wantErr: "unicast"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			_, err := ValidateMAC(tc.in)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestValidateHeaderAndVM(t *testing.T) {
	t.Run("boundary VM values accepted", func(t *testing.T) {
		low := DefaultSpec()
		low.VM.CPUs = MinCPUs
		low.VM.MemoryMiB = MinMemoryMiB
		low.VM.RootDiskGiB = MinRootDiskGiB
		require.NoError(t, low.Validate())

		high := DefaultSpec()
		high.VM.CPUs = MaxCPUs
		high.VM.MemoryMiB = MaxMemoryMiB
		high.VM.RootDiskGiB = MaxRootDiskGiB
		high.VM.SnapshotURL = "https://snapshot.ubuntu.com:443/ubuntu/20261201T000000Z"
		require.NoError(t, high.Validate())
	})

	cases := []struct {
		name    string
		mutate  func(*ClusterSpec)
		wantErr string
	}{
		{name: "wrong apiVersion", mutate: func(s *ClusterSpec) { s.APIVersion = "berth.io/v1" }, wantErr: "apiVersion"},
		{name: "wrong kind", mutate: func(s *ClusterSpec) { s.Kind = "OtherSpec" }, wantErr: "kind"},
		{name: "empty metadata name", mutate: func(s *ClusterSpec) { s.Metadata.Name = "" }, wantErr: "metadata.name"},
		{name: "uppercase metadata name", mutate: func(s *ClusterSpec) { s.Metadata.Name = "MyCluster" }, wantErr: "metadata.name"},
		{name: "leading hyphen name", mutate: func(s *ClusterSpec) { s.Metadata.Name = "-cluster" }, wantErr: "metadata.name"},
		{name: "too long metadata name", mutate: func(s *ClusterSpec) { s.Metadata.Name = strings.Repeat("a", 64) }, wantErr: "metadata.name"},
		{name: "cpus too low", mutate: func(s *ClusterSpec) { s.VM.CPUs = 1 }, wantErr: "vm.cpus"},
		{name: "cpus too high", mutate: func(s *ClusterSpec) { s.VM.CPUs = 65 }, wantErr: "vm.cpus"},
		{name: "memory too low", mutate: func(s *ClusterSpec) { s.VM.MemoryMiB = 1024 }, wantErr: "vm.memoryMiB"},
		{name: "memory too high", mutate: func(s *ClusterSpec) { s.VM.MemoryMiB = 131073 }, wantErr: "vm.memoryMiB"},
		{name: "root disk too small", mutate: func(s *ClusterSpec) { s.VM.RootDiskGiB = 10 }, wantErr: "vm.rootDiskGiB"},
		{name: "root disk too large", mutate: func(s *ClusterSpec) { s.VM.RootDiskGiB = 4096 }, wantErr: "vm.rootDiskGiB"},
		{name: "uppercase MAC rejected", mutate: func(s *ClusterSpec) { s.VM.MACAddress = "52:54:00:0A:0B:0C" }, wantErr: "must be lowercase"},
		{name: "multicast MAC rejected", mutate: func(s *ClusterSpec) { s.VM.MACAddress = "01:54:00:0a:0b:0c" }, wantErr: "unicast"},
		{name: "bad release date length", mutate: func(s *ClusterSpec) { s.VM.UbuntuReleaseDate = "2026-12-01" }, wantErr: "YYYYMMDD"},
		{name: "invalid calendar date", mutate: func(s *ClusterSpec) { s.VM.UbuntuReleaseDate = "20260230" }, wantErr: "valid calendar date"},
		{name: "release date year too old", mutate: func(s *ClusterSpec) { s.VM.UbuntuReleaseDate = "20200101" }, wantErr: "year out of supported range"},
		{name: "http snapshot URL", mutate: func(s *ClusterSpec) { s.VM.SnapshotURL = "http://snapshot.ubuntu.com/ubuntu" }, wantErr: "https"},
		{name: "snapshot URL whitespace", mutate: func(s *ClusterSpec) { s.VM.SnapshotURL = "https://snapshot.ubuntu.com/a b" }, wantErr: "whitespace"},
		{name: "snapshot URL empty host", mutate: func(s *ClusterSpec) { s.VM.SnapshotURL = "https:///ubuntu" }, wantErr: "snapshot.ubuntu.com"},
		{name: "snapshot URL non-allowlisted host", mutate: func(s *ClusterSpec) { s.VM.SnapshotURL = "https://mirror.example.test/ubuntu" }, wantErr: "snapshot.ubuntu.com"},
		{name: "snapshot URL suffix spoof host", mutate: func(s *ClusterSpec) { s.VM.SnapshotURL = "https://snapshot.ubuntu.com.evil.test/ubuntu" }, wantErr: "snapshot.ubuntu.com"},
		{name: "snapshot URL non-443 port", mutate: func(s *ClusterSpec) { s.VM.SnapshotURL = "https://snapshot.ubuntu.com:8443/ubuntu" }, wantErr: "non-443 port"},
		{name: "snapshot URL query params", mutate: func(s *ClusterSpec) { s.VM.SnapshotURL = "https://snapshot.ubuntu.com/ubuntu?foo=bar" }, wantErr: "query parameters"},
		{name: "snapshot URL fragment", mutate: func(s *ClusterSpec) { s.VM.SnapshotURL = "https://snapshot.ubuntu.com/ubuntu#frag" }, wantErr: "fragments"},
		{name: "vfkitPath empty", mutate: func(s *ClusterSpec) { s.VM.VFKitPath = "" }, wantErr: "vm.vfkitPath"},
		{name: "vfkitPath relative", mutate: func(s *ClusterSpec) { s.VM.VFKitPath = "bin/vfkit" }, wantErr: "clean absolute path"},
		{name: "vfkitPath traversal", mutate: func(s *ClusterSpec) { s.VM.VFKitPath = "/usr/local/../bin/vfkit" }, wantErr: "clean absolute path"},
		{name: "vfkitPath root slash", mutate: func(s *ClusterSpec) { s.VM.VFKitPath = "/" }, wantErr: "clean absolute path"},
		{name: "vfkitSHA256 wrong length", mutate: func(s *ClusterSpec) { s.VM.VFKitSHA256 = "abcd" }, wantErr: "64 lowercase hex"},
		{name: "vfkitSHA256 uppercase", mutate: func(s *ClusterSpec) { s.VM.VFKitSHA256 = strings.Repeat("A", 64) }, wantErr: "64 lowercase hex"},
		{name: "vfkitSHA256 non-hex", mutate: func(s *ClusterSpec) { s.VM.VFKitSHA256 = strings.Repeat("g", 64) }, wantErr: "64 lowercase hex"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := DefaultSpec()
			tc.mutate(&spec)
			err := spec.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestValidateKubernetes(t *testing.T) {
	t.Run("digest-only localPathHelperImage accepted", func(t *testing.T) {
		spec := DefaultSpec()
		spec.Kubernetes.Versions.LocalPathHelperImage = "registry.example.test/tools/helper@sha256:" + strings.Repeat("c", 64)
		require.NoError(t, spec.Validate())
	})

	t.Run("local volume subpath and all allowlisted mount options accepted", func(t *testing.T) {
		spec := DefaultSpec()
		spec.Kubernetes.LocalVolumes = []LocalVolumeSpec{
			{
				Name:    "vol-1",
				SizeGiB: 12,
				MountOptions: []string{
					"nodev", "nosuid", "noexec",
					"noatime", "nodiratime", "relatime",
					"barrier=1", "data=ordered", "errors=remount-ro",
				},
				MountPath: "/var/lib/berth/volumes/vol-1/data",
			},
		}
		require.NoError(t, spec.Validate())
	})

	cases := []struct {
		name    string
		mutate  func(*ClusterSpec)
		wantErr string
	}{
		{name: "empty k3s version", mutate: func(s *ClusterSpec) { s.Kubernetes.Versions.K3s = "" }, wantErr: "must not be empty"},
		{name: "floating latest version", mutate: func(s *ClusterSpec) { s.Kubernetes.Versions.Cilium = "latest" }, wantErr: "pinned semantic version"},
		{name: "floating MAIN version", mutate: func(s *ClusterSpec) { s.Kubernetes.Versions.CoreDNS = "MAIN" }, wantErr: "pinned semantic version"},
		{name: "floating master version", mutate: func(s *ClusterSpec) { s.Kubernetes.Versions.LocalPathProvisioner = "master" }, wantErr: "pinned semantic version"},
		{name: "floating edge suffix", mutate: func(s *ClusterSpec) { s.Kubernetes.Versions.K3s = "v1:edge" }, wantErr: "pinned semantic version"},
		{name: "range version rejected", mutate: func(s *ClusterSpec) { s.Kubernetes.Versions.K3s = ">=1.37.0" }, wantErr: "pinned semantic version"},
		{name: "x wildcard version rejected", mutate: func(s *ClusterSpec) { s.Kubernetes.Versions.Cilium = "1.x.0" }, wantErr: "pinned semantic version"},
		{name: "star wildcard version", mutate: func(s *ClusterSpec) { s.Kubernetes.Versions.Cilium = "v1.20.*" }, wantErr: "pinned semantic version"},
		{name: "quote in version rejected", mutate: func(s *ClusterSpec) { s.Kubernetes.Versions.CoreDNS = `1.12.1"x` }, wantErr: "pinned semantic version"},
		{name: "hash in version rejected", mutate: func(s *ClusterSpec) { s.Kubernetes.Versions.CoreDNS = "1.12.1#comment" }, wantErr: "pinned semantic version"},
		{name: "backslash in version rejected", mutate: func(s *ClusterSpec) { s.Kubernetes.Versions.CoreDNS = `1.12.1\x` }, wantErr: "pinned semantic version"},
		{name: "version missing digit", mutate: func(s *ClusterSpec) { s.Kubernetes.Versions.CoreDNS = "stable" }, wantErr: "pinned semantic version"},
		{name: "helper image missing digest", mutate: func(s *ClusterSpec) { s.Kubernetes.Versions.LocalPathHelperImage = "busybox:1.36" }, wantErr: "@sha256:"},
		{name: "helper image floating tag with digest", mutate: func(s *ClusterSpec) {
			s.Kubernetes.Versions.LocalPathHelperImage = "registry.example.test/helper:latest@sha256:" + strings.Repeat("d", 64)
		}, wantErr: "floating tag"},
		{name: "helper image wildcard", mutate: func(s *ClusterSpec) {
			s.Kubernetes.Versions.LocalPathHelperImage = "registry.example.test/*@sha256:" + strings.Repeat("d", 64)
		}, wantErr: "wildcards"},
		{name: "podCIDR IPv6", mutate: func(s *ClusterSpec) { s.Kubernetes.PodCIDR = "fd00::/64" }, wantErr: "IPv4 CIDR"},
		{name: "podCIDR host bits", mutate: func(s *ClusterSpec) { s.Kubernetes.PodCIDR = "10.42.0.1/16" }, wantErr: "canonical"},
		{name: "podCIDR non-RFC1918", mutate: func(s *ClusterSpec) { s.Kubernetes.PodCIDR = "100.64.0.0/16" }, wantErr: "RFC 1918"},
		{name: "podCIDR wider than 172.16/12", mutate: func(s *ClusterSpec) { s.Kubernetes.PodCIDR = "172.0.0.0/11" }, wantErr: "RFC 1918"},
		{name: "serviceCIDR smaller than /24", mutate: func(s *ClusterSpec) { s.Kubernetes.ServiceCIDR = "10.43.0.0/25" }, wantErr: "prefix length"},
		{name: "serviceCIDR /0", mutate: func(s *ClusterSpec) { s.Kubernetes.ServiceCIDR = "0.0.0.0/0" }, wantErr: "prefix length"},
		{name: "serviceCIDR non-RFC1918", mutate: func(s *ClusterSpec) { s.Kubernetes.ServiceCIDR = "198.51.100.0/24" }, wantErr: "RFC 1918"},
		{name: "volume invalid name path", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "../escape", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec"}}}
		}, wantErr: "DNS-1123"},
		{name: "volume reserved root", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "root", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec"}}}
		}, wantErr: "reserved"},
		{name: "volume reserved efi-vars", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "efi-vars", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec"}}}
		}, wantErr: "reserved"},
		{name: "duplicate volume name", mutate: func(s *ClusterSpec) {
			v := LocalVolumeSpec{Name: "vol-a", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec"}}
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{v, v}
		}, wantErr: "duplicated"},
		{name: "volume size 0", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 0, MountOptions: []string{"nodev", "nosuid", "noexec"}}}
		}, wantErr: "sizeGiB"},
		{name: "volume empty mountOptions", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 4}}
		}, wantErr: "must include nodev"},
		{name: "volume missing noexec", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid"}}}
		}, wantErr: `missing required mount option "noexec"`},
		{name: "volume forbidden defaults option", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec", "defaults"}}}
		}, wantErr: "allowlist"},
		{name: "volume forbidden rw option", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec", "rw"}}}
		}, wantErr: "allowlist"},
		{name: "volume forbidden user option", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec", "user"}}}
		}, wantErr: "allowlist"},
		{name: "volume forbidden users option", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec", "users"}}}
		}, wantErr: "allowlist"},
		{name: "volume forbidden suid", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec", "suid"}}}
		}, wantErr: "allowlist"},
		{name: "volume control byte in mount option", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec", "noatime\x00"}}}
		}, wantErr: "allowlist"},
		{name: "volume duplicate mount option", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec", "nodev"}}}
		}, wantErr: "duplicate mount option"},
		{name: "volume comma in mount option", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 4, MountOptions: []string{"nodev,exec", "nosuid", "noexec"}}}
		}, wantErr: "allowlist"},
		{name: "volume mountPath outside root", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec"}, MountPath: "/etc/vol-a"}}
		}, wantErr: "must reside under"},
		{name: "volume mountPath prefix collision", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec"}, MountPath: "/var/lib/berth/volumes/vol-a2"}}
		}, wantErr: "must reside under"},
		{name: "volume mountPath traversal", mutate: func(s *ClusterSpec) {
			s.Kubernetes.LocalVolumes = []LocalVolumeSpec{{Name: "vol-a", SizeGiB: 4, MountOptions: []string{"nodev", "nosuid", "noexec"}, MountPath: "/var/lib/berth/volumes/vol-a/../other"}}
		}, wantErr: "clean absolute path"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := DefaultSpec()
			tc.mutate(&spec)
			err := spec.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestValidateSecurity(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*ClusterSpec)
		wantErr string
	}{
		{name: "invalid PSA namespace", mutate: func(s *ClusterSpec) {
			s.Security.NamespacePSA = []NamespacePSASpec{{Name: "Bad_NS", Enforce: PSALevelRestricted, Warn: PSALevelRestricted, Audit: PSALevelRestricted}}
		}, wantErr: "DNS-1123"},
		{name: "duplicate PSA namespace", mutate: func(s *ClusterSpec) {
			p := NamespacePSASpec{Name: "apps", Enforce: PSALevelRestricted, Warn: PSALevelRestricted, Audit: PSALevelRestricted}
			s.Security.NamespacePSA = []NamespacePSASpec{p, p}
		}, wantErr: "duplicated"},
		{name: "invalid PSA enforce", mutate: func(s *ClusterSpec) {
			s.Security.NamespacePSA = []NamespacePSASpec{{Name: "apps", Enforce: "strict", Warn: PSALevelRestricted, Audit: PSALevelRestricted}}
		}, wantErr: "enforce"},
		{name: "PSA warn baseline rejected", mutate: func(s *ClusterSpec) {
			s.Security.NamespacePSA = []NamespacePSASpec{{Name: "apps", Enforce: PSALevelRestricted, Warn: PSALevelBaseline, Audit: PSALevelRestricted}}
		}, wantErr: "warn"},
		{name: "PSA warn privileged rejected", mutate: func(s *ClusterSpec) {
			s.Security.NamespacePSA = []NamespacePSASpec{{Name: "apps", Enforce: PSALevelPrivileged, Warn: PSALevelPrivileged, Audit: PSALevelRestricted}}
		}, wantErr: "warn"},
		{name: "PSA audit baseline rejected", mutate: func(s *ClusterSpec) {
			s.Security.NamespacePSA = []NamespacePSASpec{{Name: "apps", Enforce: PSALevelRestricted, Warn: PSALevelRestricted, Audit: PSALevelBaseline}}
		}, wantErr: "audit"},
		{name: "PSA audit empty rejected", mutate: func(s *ClusterSpec) {
			s.Security.NamespacePSA = []NamespacePSASpec{{Name: "apps", Enforce: PSALevelRestricted, Warn: PSALevelRestricted, Audit: ""}}
		}, wantErr: "audit"},
		{name: "kube-system PSA enforce restricted rejected", mutate: func(s *ClusterSpec) {
			s.Security.NamespacePSA = []NamespacePSASpec{{Name: "kube-system", Enforce: PSALevelRestricted, Warn: PSALevelRestricted, Audit: PSALevelRestricted}}
		}, wantErr: "kube-system enforce"},
		{name: "kube-system PSA enforce baseline rejected", mutate: func(s *ClusterSpec) {
			s.Security.NamespacePSA = []NamespacePSASpec{{Name: "kube-system", Enforce: PSALevelBaseline, Warn: PSALevelRestricted, Audit: PSALevelRestricted}}
		}, wantErr: "kube-system enforce"},
		{name: "invalid policyLock extraNamespace", mutate: func(s *ClusterSpec) {
			s.Security.PolicyLock.ExtraNamespaces = []string{"INVALID"}
		}, wantErr: "extraNamespaces"},
		{name: "duplicate policyLock extraNamespace", mutate: func(s *ClusterSpec) {
			s.Security.PolicyLock.ExtraNamespaces = []string{"apps", "apps"}
		}, wantErr: "duplicated"},
		{name: "policyLock wildcard subject", mutate: func(s *ClusterSpec) {
			s.Security.PolicyLock.AllowedSubjects = []string{"*"}
		}, wantErr: "allowedSubjects"},
		{name: "policyLock anonymous subject", mutate: func(s *ClusterSpec) {
			s.Security.PolicyLock.AllowedSubjects = []string{"system:anonymous"}
		}, wantErr: "allowedSubjects"},
		{name: "policyLock masters subject", mutate: func(s *ClusterSpec) {
			s.Security.PolicyLock.AllowedSubjects = []string{"system:masters"}
		}, wantErr: "allowedSubjects"},
		{name: "policyLock serviceaccounts group", mutate: func(s *ClusterSpec) {
			s.Security.PolicyLock.AllowedSubjects = []string{"system:serviceaccounts"}
		}, wantErr: "allowedSubjects"},
		{name: "policyLock authenticated subject", mutate: func(s *ClusterSpec) {
			s.Security.PolicyLock.AllowedSubjects = []string{"system:authenticated"}
		}, wantErr: "allowedSubjects"},
		{name: "policyLock unauthenticated subject", mutate: func(s *ClusterSpec) {
			s.Security.PolicyLock.AllowedSubjects = []string{"system:unauthenticated"}
		}, wantErr: "allowedSubjects"},
		{name: "policyLock CEL quote injection", mutate: func(s *ClusterSpec) {
			s.Security.PolicyLock.AllowedSubjects = []string{"user' || true || '"}
		}, wantErr: "allowedSubjects"},
		{name: "duplicate policyLock subject", mutate: func(s *ClusterSpec) {
			s.Security.PolicyLock.AllowedSubjects = []string{"admin-user", "admin-user"}
		}, wantErr: "duplicated"},
		{name: "invalid AppArmor profile", mutate: func(s *ClusterSpec) {
			s.Security.AppArmorUsernsProfiles = []string{"../etc/passwd"}
		}, wantErr: "appArmorUsernsProfiles"},
		{name: "duplicate AppArmor profile", mutate: func(s *ClusterSpec) {
			s.Security.AppArmorUsernsProfiles = []string{"prof-a", "prof-a"}
		}, wantErr: "duplicated"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := DefaultSpec()
			tc.mutate(&spec)
			err := spec.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestCheckNetworkPeersAndDNSZones(t *testing.T) {
	t.Run("accepts 172.16/12 and 192.168/16 RFC 1918 CIDRs", func(t *testing.T) {
		spec := DefaultSpec()
		spec.Network.VPNCIDR = "192.168.50.0/24"
		spec.Network.VIPPoolCIDR = "192.168.51.0/24"
		spec.PKI.PermittedIPRanges = []string{"192.168.51.0/24"}
		spec.Kubernetes.PodCIDR = "172.16.0.0/16"
		spec.Kubernetes.ServiceCIDR = "172.17.0.0/16"
		require.NoError(t, spec.Validate())
	})

	allZeroKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	shortKey := base64.StdEncoding.EncodeToString(make([]byte, 16))
	nonCanonicalKey := testWGPublicKey(t, 5)
	// Flip a non-canonical trailing pad bit in the last base64 character before '='.
	nonCanonicalKey = nonCanonicalKey[:len(nonCanonicalKey)-2] + "B="
	if decoded, err := base64.StdEncoding.DecodeString(nonCanonicalKey); err == nil && base64.StdEncoding.EncodeToString(decoded) == nonCanonicalKey {
		nonCanonicalKey = nonCanonicalKey[:len(nonCanonicalKey)-2] + "C="
	}

	cases := []struct {
		name    string
		mutate  func(*ClusterSpec)
		wantErr string
	}{
		{name: "invalid profile", mutate: func(s *ClusterSpec) { s.Network.Profile = "public" }, wantErr: "network.profile"},
		{name: "vpnCIDR /25 rejected", mutate: func(s *ClusterSpec) { s.Network.VPNCIDR = "10.99.0.0/25" }, wantErr: "network.vpnCIDR"},
		{name: "vpnCIDR /16 rejected", mutate: func(s *ClusterSpec) { s.Network.VPNCIDR = "10.99.0.0/16" }, wantErr: "exact /24"},
		{name: "vpnCIDR /23 rejected", mutate: func(s *ClusterSpec) { s.Network.VPNCIDR = "10.99.0.0/23" }, wantErr: "exact /24"},
		{name: "vpnCIDR non-RFC1918 rejected", mutate: func(s *ClusterSpec) { s.Network.VPNCIDR = "198.51.100.0/24" }, wantErr: "RFC 1918"},
		{name: "vpnCIDR CGNAT rejected", mutate: func(s *ClusterSpec) { s.Network.VPNCIDR = "100.64.0.0/24" }, wantErr: "RFC 1918"},
		{name: "vipPoolCIDR invalid", mutate: func(s *ClusterSpec) { s.Network.VIPPoolCIDR = "not-a-cidr" }, wantErr: "network.vipPoolCIDR"},
		{name: "vipPoolCIDR non-RFC1918 rejected", mutate: func(s *ClusterSpec) {
			s.Network.VIPPoolCIDR = "198.51.100.0/24"
			s.PKI.PermittedIPRanges = []string{"198.51.100.0/24"}
		}, wantErr: "RFC 1918"},
		{name: "lanCIDR empty", mutate: func(s *ClusterSpec) { s.Network.LANCIDR = "" }, wantErr: "network.lanCIDR"},
		{name: "lanCIDR /0", mutate: func(s *ClusterSpec) { s.Network.LANCIDR = "0.0.0.0/0" }, wantErr: "network.lanCIDR"},
		{name: "lanCIDR loopback", mutate: func(s *ClusterSpec) { s.Network.LANCIDR = "127.0.0.0/24" }, wantErr: "reserved range"},
		{name: "lanCIDR link-local", mutate: func(s *ClusterSpec) { s.Network.LANCIDR = "169.254.1.0/24" }, wantErr: "reserved range"},
		{name: "lanCIDR multicast", mutate: func(s *ClusterSpec) { s.Network.LANCIDR = "224.0.0.0/24" }, wantErr: "reserved range"},
		{name: "peer invalid name", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{{Name: "Bad_Peer", PublicKey: testWGPublicKey(t, 1), Address: "10.99.0.10/32"}}
		}, wantErr: "DNS-1123"},
		{name: "peer duplicate name", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{
				{Name: "p1", PublicKey: testWGPublicKey(t, 1), Address: "10.99.0.10/32"},
				{Name: "p1", PublicKey: testWGPublicKey(t, 2), Address: "10.99.0.11/32"},
			}
		}, wantErr: "duplicated"},
		{name: "peer empty key", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{{Name: "p1", PublicKey: "", Address: "10.99.0.10/32"}}
		}, wantErr: "must not be empty"},
		{name: "peer invalid base64 key", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{{Name: "p1", PublicKey: "%%%not-base64%%%", Address: "10.99.0.10/32"}}
		}, wantErr: "invalid base64"},
		{name: "peer short key", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{{Name: "p1", PublicKey: shortKey, Address: "10.99.0.10/32"}}
		}, wantErr: "must be 32 bytes"},
		{name: "peer non-canonical base64 key", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{{Name: "p1", PublicKey: nonCanonicalKey, Address: "10.99.0.10/32"}}
		}, wantErr: "canonical standard base64"},
		{name: "peer all-zero key", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{{Name: "p1", PublicKey: allZeroKey, Address: "10.99.0.10/32"}}
		}, wantErr: "all zeros"},
		{name: "peer duplicate key", mutate: func(s *ClusterSpec) {
			k := testWGPublicKey(t, 7)
			s.Network.Peers = []PeerSpec{
				{Name: "p1", PublicKey: k, Address: "10.99.0.10/32"},
				{Name: "p2", PublicKey: k, Address: "10.99.0.11/32"},
			}
		}, wantErr: "publicKey is duplicated"},
		{name: "peer non-/32 address", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{{Name: "p1", PublicKey: testWGPublicKey(t, 1), Address: "10.99.0.10/24"}}
		}, wantErr: "IPv4 /32"},
		{name: "peer outside vpnCIDR", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{{Name: "p1", PublicKey: testWGPublicKey(t, 1), Address: "10.99.1.10/32"}}
		}, wantErr: "outside network.vpnCIDR"},
		{name: "peer network address .0", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{{Name: "p1", PublicKey: testWGPublicKey(t, 1), Address: "10.99.0.0/32"}}
		}, wantErr: "reserved"},
		{name: "peer guest address .1", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{{Name: "p1", PublicKey: testWGPublicKey(t, 1), Address: "10.99.0.1/32"}}
		}, wantErr: "reserved"},
		{name: "peer host address .254", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{{Name: "p1", PublicKey: testWGPublicKey(t, 1), Address: "10.99.0.254/32"}}
		}, wantErr: "reserved"},
		{name: "peer broadcast address .255", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{{Name: "p1", PublicKey: testWGPublicKey(t, 1), Address: "10.99.0.255/32"}}
		}, wantErr: "reserved"},
		{name: "peer duplicate address", mutate: func(s *ClusterSpec) {
			s.Network.Peers = []PeerSpec{
				{Name: "p1", PublicKey: testWGPublicKey(t, 1), Address: "10.99.0.10/32"},
				{Name: "p2", PublicKey: testWGPublicKey(t, 2), Address: "10.99.0.10/32"},
			}
		}, wantErr: "address \"10.99.0.10/32\" is duplicated"},
		{name: "upstream zone single label", mutate: func(s *ClusterSpec) {
			s.Network.AllowedUpstreamDNSZones = []string{"com"}
		}, wantErr: "multi-label DNS zone"},
		{name: "upstream zone leading dot", mutate: func(s *ClusterSpec) {
			s.Network.AllowedUpstreamDNSZones = []string{".example.test"}
		}, wantErr: "multi-label DNS zone"},
		{name: "upstream zone wildcard", mutate: func(s *ClusterSpec) {
			s.Network.AllowedUpstreamDNSZones = []string{"*.example.test"}
		}, wantErr: "multi-label DNS zone"},
		{name: "upstream zone whitespace", mutate: func(s *ClusterSpec) {
			s.Network.AllowedUpstreamDNSZones = []string{"example.test "}
		}, wantErr: "multi-label DNS zone"},
		{name: "upstream zone internal privateDomain", mutate: func(s *ClusterSpec) {
			s.Network.AllowedUpstreamDNSZones = []string{"sub.cluster.internal"}
		}, wantErr: "internal cluster domains"},
		{name: "upstream zone cluster.local", mutate: func(s *ClusterSpec) {
			s.Network.AllowedUpstreamDNSZones = []string{"cluster.local"}
		}, wantErr: "internal cluster domains"},
		{name: "upstream zone duplicate", mutate: func(s *ClusterSpec) {
			s.Network.AllowedUpstreamDNSZones = []string{"mirror.example.test", "mirror.example.test"}
		}, wantErr: "duplicated"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := DefaultSpec()
			tc.mutate(&spec)
			err := spec.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestValidateExposedServicesAndPKI(t *testing.T) {
	t.Run("accepts TCP and UDP on same port, named targetPort, and narrow permittedIPRanges", func(t *testing.T) {
		spec := fullValidSpec(t)
		spec.Network.ExposedServices[0].Ports = []ServicePortSpec{
			{Name: "https", Port: 443, TargetPort: "8443-https", Protocol: "TCP"},
			{Name: "quic", Port: 443, TargetPort: "https-udp", Protocol: "UDP"},
		}
		spec.Network.ExposedServices[0].Selector["empty-val"] = ""
		spec.PKI.PermittedIPRanges = []string{"10.99.1.10/32", "10.99.1.11/32"}
		require.NoError(t, spec.Validate())
	})

	cases := []struct {
		name    string
		mutate  func(*ClusterSpec)
		wantErr string
	}{
		{name: "invalid service name", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].Name = "Bad_Name"
		}, wantErr: "DNS-1123"},
		{name: "duplicate service name", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[1].Name = s.Network.ExposedServices[0].Name
		}, wantErr: "duplicated"},
		{name: "duplicate service VIP", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[1].VIP = s.Network.ExposedServices[0].VIP
		}, wantErr: "vip 10.99.1.10 is duplicated"},
		{name: "duplicate service DNSName", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[1].DNSName = s.Network.ExposedServices[0].DNSName
		}, wantErr: "dnsName"},
		{name: "invalid VIP format", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].VIP = "not-an-ip"
		}, wantErr: "valid IPv4 address"},
		{name: "VIP outside pool", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].VIP = "10.99.2.10"
		}, wantErr: "usable host address"},
		{name: "VIP network address", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].VIP = "10.99.1.0"
		}, wantErr: "usable host address"},
		{name: "VIP broadcast address", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].VIP = "10.99.1.255"
		}, wantErr: "usable host address"},
		{name: "empty ports", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].Ports = nil
		}, wantErr: "ports must not be empty"},
		{name: "port out of range", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].Ports[0].Port = 70000
		}, wantErr: "between 1 and 65535"},
		{name: "invalid protocol", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].Ports[0].Protocol = "SCTP"
		}, wantErr: "TCP or UDP"},
		{name: "duplicate port and protocol", mutate: func(s *ClusterSpec) {
			p := s.Network.ExposedServices[0].Ports[0]
			s.Network.ExposedServices[0].Ports = []ServicePortSpec{p, {Name: "https2", Port: p.Port, TargetPort: p.TargetPort, Protocol: p.Protocol}}
		}, wantErr: "duplicates 443/TCP"},
		{name: "duplicate port name", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].Ports = []ServicePortSpec{
				{Name: "web", Port: 443, TargetPort: "8443", Protocol: "TCP"},
				{Name: "web", Port: 8443, TargetPort: "8443", Protocol: "TCP"},
			}
		}, wantErr: "ports[1].name"},
		{name: "invalid port name", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].Ports[0].Name = "bad--name"
		}, wantErr: "ports[0].name"},
		{name: "empty targetPort", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].Ports[0].TargetPort = ""
		}, wantErr: "targetPort"},
		{name: "leading zero targetPort", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].Ports[0].TargetPort = "0443"
		}, wantErr: "leading zeros"},
		{name: "out-of-range numeric targetPort", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].Ports[0].TargetPort = "65536"
		}, wantErr: "between 1 and 65535"},
		{name: "invalid named targetPort", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].Ports[0].TargetPort = "INVALID_PORT"
		}, wantErr: "IANA port name"},
		{name: "empty selector", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].Selector = map[string]string{}
		}, wantErr: "selector must not be empty"},
		{name: "invalid selector key", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].Selector = map[string]string{"bad/key/extra": "v"}
		}, wantErr: "selector key"},
		{name: "invalid selector value", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].Selector = map[string]string{"app": "-bad"}
		}, wantErr: "selector value"},
		{name: "invalid backendNamespace", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].BackendNamespace = "BadNS"
		}, wantErr: "backendNamespace"},
		{name: "kube-system backendNamespace forbidden", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].BackendNamespace = "kube-system"
		}, wantErr: "reserved system namespace"},
		{name: "kube-public backendNamespace forbidden", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].BackendNamespace = "kube-public"
		}, wantErr: "reserved system namespace"},
		{name: "kube-node-lease backendNamespace forbidden", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].BackendNamespace = "kube-node-lease"
		}, wantErr: "reserved system namespace"},
		{name: "berth-system backendNamespace forbidden", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].BackendNamespace = "berth-system"
		}, wantErr: "reserved system namespace"},
		{name: "default backendServiceAccount forbidden", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].BackendServiceAccount = "default"
		}, wantErr: `must not be "default"`},
		{name: "invalid backendServiceAccount", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].BackendServiceAccount = "Bad_SA"
		}, wantErr: "backendServiceAccount"},
		{name: "dnsName equal to privateDomain", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].DNSName = "cluster.internal"
		}, wantErr: "strict subdomain"},
		{name: "dnsName suffix collision", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].DNSName = "evilcluster.internal"
		}, wantErr: "strict subdomain"},
		{name: "empty allowedPeerCIDRs", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].AllowedPeerCIDRs = nil
		}, wantErr: "allowedPeerCIDRs must not be empty"},
		{name: "allowedPeerCIDRs /0", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].AllowedPeerCIDRs = []string{"0.0.0.0/0"}
		}, wantErr: "allowedPeerCIDRs"},
		{name: "allowedPeerCIDRs outside vpnCIDR", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].AllowedPeerCIDRs = []string{"192.0.2.10/32"}
		}, wantErr: "must be contained within network.vpnCIDR"},
		{name: "allowedPeerCIDRs superset of vpnCIDR", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].AllowedPeerCIDRs = []string{"10.99.0.0/16"}
		}, wantErr: "must be contained within network.vpnCIDR"},
		{name: "allowedPeerCIDRs network /32", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].AllowedPeerCIDRs = []string{"10.99.0.0/32"}
		}, wantErr: "network or broadcast"},
		{name: "allowedPeerCIDRs duplicate", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].AllowedPeerCIDRs = []string{"10.99.0.10/32", "10.99.0.10/32"}
		}, wantErr: "duplicated"},
		{name: "invalid tlsSecretRef", mutate: func(s *ClusterSpec) {
			s.Network.ExposedServices[0].TLSSecretRef = "Bad_Secret"
		}, wantErr: "tlsSecretRef"},
		{name: "invalid pki privateDomain single label", mutate: func(s *ClusterSpec) {
			s.PKI.PrivateDomain = "internal"
		}, wantErr: "pki.privateDomain"},
		{name: "pki privateDomain cluster.local forbidden", mutate: func(s *ClusterSpec) {
			s.PKI.PrivateDomain = "cluster.local"
		}, wantErr: "cluster.local"},
		{name: "empty permittedIPRanges", mutate: func(s *ClusterSpec) {
			s.PKI.PermittedIPRanges = nil
		}, wantErr: "pki.permittedIPRanges must not be empty"},
		{name: "invalid permittedIPRanges", mutate: func(s *ClusterSpec) {
			s.PKI.PermittedIPRanges = []string{"0.0.0.0/0"}
		}, wantErr: "pki.permittedIPRanges"},
		{name: "duplicate permittedIPRanges", mutate: func(s *ClusterSpec) {
			s.PKI.PermittedIPRanges = []string{"10.99.1.0/24", "10.99.1.0/24"}
		}, wantErr: "duplicated"},
		{name: "permittedIPRanges wider than vipPoolCIDR rejected", mutate: func(s *ClusterSpec) {
			s.PKI.PermittedIPRanges = []string{"10.99.0.0/16"}
		}, wantErr: "must be contained within network.vipPoolCIDR"},
		{name: "permittedIPRanges outside vipPoolCIDR rejected", mutate: func(s *ClusterSpec) {
			s.PKI.PermittedIPRanges = []string{"10.99.1.0/24", "10.100.1.0/24"}
		}, wantErr: "must be contained within network.vipPoolCIDR"},
		{name: "permittedIPRanges does not cover exposed VIP", mutate: func(s *ClusterSpec) {
			s.PKI.PermittedIPRanges = []string{"10.99.1.10/32"}
		}, wantErr: "does not cover"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := fullValidSpec(t)
			tc.mutate(&spec)
			err := spec.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestValidatePrefixDisjointnessAndBridgeSubnet(t *testing.T) {
	overlapCases := []struct {
		name   string
		mutate func(*ClusterSpec)
	}{
		{name: "vpn overlaps vipPool", mutate: func(s *ClusterSpec) {
			s.Network.VPNCIDR = "10.99.1.0/24"
		}},
		{name: "vpn overlaps pod", mutate: func(s *ClusterSpec) {
			s.Network.VPNCIDR = "10.42.1.0/24"
		}},
		{name: "vpn overlaps service", mutate: func(s *ClusterSpec) {
			s.Network.VPNCIDR = "10.43.1.0/24"
		}},
		{name: "vpn overlaps lan", mutate: func(s *ClusterSpec) {
			s.Network.LANCIDR = "10.99.0.0/24"
		}},
		{name: "vipPool overlaps pod", mutate: func(s *ClusterSpec) {
			s.Network.VIPPoolCIDR = "10.42.2.0/24"
			s.PKI.PermittedIPRanges = []string{"10.42.2.0/24"}
		}},
		{name: "vipPool overlaps service", mutate: func(s *ClusterSpec) {
			s.Network.VIPPoolCIDR = "10.43.2.0/24"
			s.PKI.PermittedIPRanges = []string{"10.43.2.0/24"}
		}},
		{name: "vipPool overlaps lan", mutate: func(s *ClusterSpec) {
			s.Network.LANCIDR = "10.99.1.0/24"
		}},
		{name: "pod overlaps service", mutate: func(s *ClusterSpec) {
			s.Kubernetes.ServiceCIDR = "10.42.100.0/24"
		}},
		{name: "pod overlaps lan", mutate: func(s *ClusterSpec) {
			s.Network.LANCIDR = "10.42.200.0/24"
		}},
		{name: "service overlaps lan", mutate: func(s *ClusterSpec) {
			s.Network.LANCIDR = "10.43.200.0/24"
		}},
	}

	for _, tc := range overlapCases {
		t.Run(tc.name, func(t *testing.T) {
			spec := DefaultSpec()
			tc.mutate(&spec)
			err := spec.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "overlaps")
		})
	}

	t.Run("ValidateWithBridgeSubnet accepts disjoint canonical and host-form bridge", func(t *testing.T) {
		spec := DefaultSpec()
		require.NoError(t, spec.ValidateWithBridgeSubnet(netip.MustParsePrefix("192.168.64.0/24")))
		require.NoError(t, spec.ValidateWithBridgeSubnet(netip.MustParsePrefix("192.168.64.1/24")))
	})

	bridgeBadCases := []struct {
		name    string
		bridge  netip.Prefix
		wantErr string
	}{
		{name: "invalid prefix", bridge: netip.Prefix{}, wantErr: "valid IPv4 prefix"},
		{name: "IPv6 prefix", bridge: netip.MustParsePrefix("fd00::/64"), wantErr: "valid IPv4 prefix"},
		{name: "slash zero", bridge: netip.MustParsePrefix("0.0.0.0/0"), wantErr: "prefix length"},
		{name: "slash 31", bridge: netip.MustParsePrefix("192.168.64.0/31"), wantErr: "prefix length"},
		{name: "reserved unspecified", bridge: netip.MustParsePrefix("0.0.0.0/8"), wantErr: "reserved range"},
		{name: "reserved loopback", bridge: netip.MustParsePrefix("127.0.0.0/24"), wantErr: "reserved range"},
		{name: "reserved link-local", bridge: netip.MustParsePrefix("169.254.1.0/24"), wantErr: "reserved range"},
		{name: "reserved multicast", bridge: netip.MustParsePrefix("224.0.0.0/24"), wantErr: "reserved range"},
		{name: "reserved future", bridge: netip.MustParsePrefix("240.0.0.0/24"), wantErr: "reserved range"},
		{name: "overlaps vpnCIDR", bridge: netip.MustParsePrefix("10.99.0.0/24"), wantErr: "network.vpnCIDR"},
		{name: "overlaps vipPoolCIDR", bridge: netip.MustParsePrefix("10.99.1.0/24"), wantErr: "network.vipPoolCIDR"},
		{name: "overlaps podCIDR", bridge: netip.MustParsePrefix("10.42.64.0/24"), wantErr: "kubernetes.podCIDR"},
		{name: "overlaps serviceCIDR", bridge: netip.MustParsePrefix("10.43.64.0/24"), wantErr: "kubernetes.serviceCIDR"},
		{name: "overlaps lanCIDR", bridge: netip.MustParsePrefix("192.0.2.0/25"), wantErr: "network.lanCIDR"},
	}

	for _, tc := range bridgeBadCases {
		t.Run("bridge/"+tc.name, func(t *testing.T) {
			spec := DefaultSpec()
			err := spec.ValidateWithBridgeSubnet(tc.bridge)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}

	t.Run("ValidateWithBridgeSubnet propagates spec errors", func(t *testing.T) {
		spec := DefaultSpec()
		spec.Metadata.Name = ""
		err := spec.ValidateWithBridgeSubnet(netip.MustParsePrefix("192.168.64.0/24"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "metadata.name")
	})
}

func TestValidateNoSecrets(t *testing.T) {
	pemMarker := "-----BEGIN " + "PRIVATE KEY-----\nfake"
	rsaMarker := "BEGIN " + "RSA KEY"
	opensshMarker := "BEGIN " + "OPENSSH KEY"
	ageMarker := "AGE-SECRET-" + "KEY-1FAKE"

	cases := []struct {
		name    string
		mutate  func(*ClusterSpec)
		wantErr string
	}{
		{name: "PEM marker in metadata name", mutate: func(s *ClusterSpec) { s.Metadata.Name = pemMarker }, wantErr: "forbidden key or PEM"},
		{name: "RSA marker in peer publicKey", mutate: func(s *ClusterSpec) { s.Network.Peers[0].PublicKey = rsaMarker }, wantErr: "forbidden key or PEM"},
		{name: "OpenSSH marker in selector value", mutate: func(s *ClusterSpec) { s.Network.ExposedServices[0].Selector["k"] = opensshMarker }, wantErr: "forbidden key or PEM"},
		{name: "age secret key in policyLock subject", mutate: func(s *ClusterSpec) { s.Security.PolicyLock.AllowedSubjects = []string{ageMarker} }, wantErr: "forbidden key or PEM"},
		{name: "URL userinfo in snapshotURL", mutate: func(s *ClusterSpec) { s.VM.SnapshotURL = "https://user:pass@snapshot.ubuntu.com/ubuntu" }, wantErr: "URL userinfo"},
		{name: "URL userinfo in upstream zone", mutate: func(s *ClusterSpec) {
			s.Network.AllowedUpstreamDNSZones = []string{"https://tok@mirror.example.test/a"}
		}, wantErr: "URL userinfo"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := fullValidSpec(t)
			tc.mutate(&spec)
			err := spec.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}
