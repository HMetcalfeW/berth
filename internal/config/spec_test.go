package config

import (
	"bytes"
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func testWGPublicKey(t *testing.T, seed byte) string {
	t.Helper()
	var key [32]byte
	for i := range key {
		key[i] = seed + byte(i)
	}
	if seed == 0 {
		key[0] = 1
	}
	return base64.StdEncoding.EncodeToString(key[:])
}

func fullValidSpec(t *testing.T) ClusterSpec {
	t.Helper()
	spec := DefaultSpec()
	spec.VM.SnapshotURL = "https://snapshot.ubuntu.com/ubuntu/20261201T000000Z"
	spec.VM.VFKitSHA256 = strings.Repeat("a", 64)
	spec.Kubernetes.Versions.LocalPathHelperImage = "registry.example.test:5000/tools/helper:1.36@sha256:" + strings.Repeat("b", 64)
	spec.Kubernetes.LocalVolumes = []LocalVolumeSpec{
		{
			Name:         "data-store",
			SizeGiB:      8,
			MountOptions: []string{"nodev", "nosuid", "noexec", "noatime"},
			MountPath:    "/var/lib/berth/volumes/data-store",
		},
	}
	spec.Security = SecuritySpec{
		NamespacePSA: []NamespacePSASpec{
			{Name: "workloads", Enforce: PSALevelRestricted, Warn: PSALevelRestricted, Audit: PSALevelRestricted},
			{Name: "kube-system", Enforce: PSALevelPrivileged, Warn: PSALevelRestricted, Audit: PSALevelRestricted},
		},
		PolicyLock: PolicyLockSpec{
			ExtraNamespaces: []string{"workloads"},
			AllowedSubjects: []string{"system:serviceaccount:berth-system:reconciler"},
		},
		AppArmorUsernsProfiles: []string{"berth-userns-profile"},
	}
	spec.Network.Peers = []PeerSpec{
		{Name: "workstation-a", PublicKey: testWGPublicKey(t, 1), Address: "10.99.0.10/32"},
	}
	spec.Network.ExposedServices = []ExposedServiceSpec{
		{
			Name: "edge-https",
			VIP:  "10.99.1.10",
			Ports: []ServicePortSpec{
				{Name: "https", Port: 443, TargetPort: "8443", Protocol: "TCP"},
			},
			Selector:              map[string]string{"app.kubernetes.io/name": "edge-gateway", "tier": "edge"},
			BackendNamespace:      "workloads",
			BackendServiceAccount: "edge-gateway-sa",
			DNSName:               "edge.cluster.internal",
			AllowedPeerCIDRs:      []string{"10.99.0.10/32", "10.99.0.254/32"},
			TLSSecretRef:          "edge-tls",
		},
		{
			Name: "ssh-relay",
			VIP:  "10.99.1.11",
			Ports: []ServicePortSpec{
				{Name: "ssh", Port: 2222, TargetPort: "2222", Protocol: "TCP"},
			},
			Selector:              map[string]string{"app": "ssh-relay"},
			BackendNamespace:      "workloads",
			BackendServiceAccount: "ssh-relay-sa",
			DNSName:               "relay.cluster.internal",
			AllowedPeerCIDRs:      []string{"10.99.0.10/32"},
		},
	}
	spec.Network.AllowedUpstreamDNSZones = []string{"registry.example.test", "mirror.example.org"}
	spec.Network.CNI.SocketLBHostNamespaceOnly = true
	return spec
}

func TestDefaultSpecAndDerivedHelpers(t *testing.T) {
	spec := DefaultSpec()
	require.NoError(t, spec.Validate())

	guestIP, err := spec.GuestVPNIP()
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddr("10.99.0.1"), guestIP)

	hostIP, err := spec.HostVPNIP()
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddr("10.99.0.254"), hostIP)

	dnsIP, err := spec.ClusterDNSIP()
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddr("10.43.0.10"), dnsIP)

	assert.Equal(t, DefaultLANMTU, spec.WireGuardMTU())
	spec.Network.Profile = ProfileRoamingWG
	assert.Equal(t, DefaultRoamingMTU, spec.WireGuardMTU())

	assert.Equal(t, "/var/lib/berth/volumes/vol-a", EffectiveVolumeMountPath(LocalVolumeSpec{Name: "vol-a"}))
	assert.Equal(t, "/var/lib/berth/volumes/vol-a/sub", EffectiveVolumeMountPath(LocalVolumeSpec{
		Name:      "vol-a",
		MountPath: "/var/lib/berth/volumes/vol-a/sub",
	}))

	t.Run("custom disposable CIDRs", func(t *testing.T) {
		alt := DefaultSpec()
		alt.Network.VPNCIDR = "10.98.0.0/24"
		alt.Network.VIPPoolCIDR = "10.98.1.0/24"
		alt.PKI.PermittedIPRanges = []string{"10.98.1.0/24"}
		alt.Kubernetes.PodCIDR = "10.44.0.0/16"
		alt.Kubernetes.ServiceCIDR = "10.45.0.0/16"
		require.NoError(t, alt.Validate())

		g, err := alt.GuestVPNIP()
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddr("10.98.0.1"), g)

		h, err := alt.HostVPNIP()
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddr("10.98.0.254"), h)

		d, err := alt.ClusterDNSIP()
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddr("10.45.0.10"), d)
	})

	t.Run("derived helper errors on invalid CIDRs", func(t *testing.T) {
		bad := ClusterSpec{}
		bad.Network.VPNCIDR = "10.99.0.0/25"
		bad.Kubernetes.ServiceCIDR = "10.43.0.0/29"

		_, err := bad.GuestVPNIP()
		require.Error(t, err)
		_, err = bad.HostVPNIP()
		require.Error(t, err)
		_, err = bad.ClusterDNSIP()
		require.Error(t, err)
	})
}

func TestApplyDefaults(t *testing.T) {
	spec := ClusterSpec{
		APIVersion: APIVersion,
		Kind:       Kind,
		Metadata:   MetadataSpec{Name: "demo"},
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
			LocalVolumes: []LocalVolumeSpec{
				{Name: "cache", SizeGiB: 4},
			},
		},
		Security: SecuritySpec{
			NamespacePSA: []NamespacePSASpec{
				{Name: "apps", Enforce: PSALevelBaseline},
			},
		},
		Network: NetworkSpec{
			LANCIDR: "192.0.2.0/24",
			ExposedServices: []ExposedServiceSpec{
				{
					Name:                  "api",
					VIP:                   "10.99.1.10",
					Ports:                 []ServicePortSpec{{Port: 443}},
					Selector:              map[string]string{"app": "api"},
					BackendNamespace:      "apps",
					BackendServiceAccount: "api-sa",
					DNSName:               "api.cluster.internal",
					AllowedPeerCIDRs:      []string{"10.99.0.10/32"},
				},
			},
		},
	}

	spec.ApplyDefaults()
	require.NoError(t, spec.Validate())

	assert.Equal(t, DefaultCPUs, spec.VM.CPUs)
	assert.Equal(t, DefaultMemoryMiB, spec.VM.MemoryMiB)
	assert.Equal(t, DefaultRootDiskGiB, spec.VM.RootDiskGiB)
	assert.Equal(t, DefaultVFKitPath, spec.VM.VFKitPath)
	assert.Equal(t, DefaultPodCIDR, spec.Kubernetes.PodCIDR)
	assert.Equal(t, DefaultServiceCIDR, spec.Kubernetes.ServiceCIDR)
	assert.Equal(t, []string{"nodev", "nosuid", "noexec"}, spec.Kubernetes.LocalVolumes[0].MountOptions)
	assert.Equal(t, "/var/lib/berth/volumes/cache", spec.Kubernetes.LocalVolumes[0].MountPath)
	assert.Equal(t, PSALevelRestricted, spec.Security.NamespacePSA[0].Warn)
	assert.Equal(t, PSALevelRestricted, spec.Security.NamespacePSA[0].Audit)
	assert.Equal(t, ProfileLANOnly, spec.Network.Profile)
	assert.Equal(t, DefaultVPNCIDR, spec.Network.VPNCIDR)
	assert.Equal(t, DefaultVIPPoolCIDR, spec.Network.VIPPoolCIDR)
	assert.Equal(t, "TCP", spec.Network.ExposedServices[0].Ports[0].Protocol)
	assert.Equal(t, "443", spec.Network.ExposedServices[0].Ports[0].TargetPort)
	assert.Equal(t, DefaultPrivateDomain, spec.PKI.PrivateDomain)
	assert.Equal(t, []string{DefaultVIPPoolCIDR}, spec.PKI.PermittedIPRanges)
}

func TestLoadBytesYAMLAndJSON(t *testing.T) {
	minimalYAML := `---
apiVersion: berth.io/v1alpha1
kind: ClusterSpec
metadata:
  name: personal-mini
vm:
  macAddress: "52:54:00:0a:0b:0c"
  ubuntuReleaseDate: "20261201"
kubernetes:
  versions:
    k3s: "v1.37.3+k3s1"
    cilium: "v1.20.5"
    coreDNS: "1.12.1"
    localPathProvisioner: "v0.0.31"
network:
  lanCIDR: "192.0.2.0/24"
  peers: []
...
`

	t.Run("minimal YAML with defaults and empty peers", func(t *testing.T) {
		got, err := LoadBytes([]byte(minimalYAML))
		require.NoError(t, err)
		assert.Equal(t, "personal-mini", got.Metadata.Name)
		assert.Equal(t, DefaultCPUs, got.VM.CPUs)
		assert.Equal(t, ProfileLANOnly, got.Network.Profile)
		assert.Empty(t, got.Network.Peers)
	})

	t.Run("canonical JSON round-trip is deterministic", func(t *testing.T) {
		orig := fullValidSpec(t)
		first, err := orig.MarshalCanonicalJSON()
		require.NoError(t, err)

		loaded, err := LoadBytes(first)
		require.NoError(t, err)

		second, err := loaded.MarshalCanonicalJSON()
		require.NoError(t, err)
		assert.Equal(t, string(first), string(second))
		assert.Equal(t, orig, *loaded)
	})

	full := fullValidSpec(t)
	fullJSON, err := full.MarshalCanonicalJSON()
	require.NoError(t, err)

	badCases := []struct {
		name    string
		input   []byte
		wantErr string
	}{
		{name: "empty input", input: []byte("   \n\t "), wantErr: "empty"},
		{name: "comment-only YAML", input: []byte("# only a comment\n"), wantErr: "decode YAML"},
		{name: "invalid YAML syntax", input: []byte("apiVersion: [\n"), wantErr: "decode YAML"},
		{
			name:    "YAML unknown top-level field",
			input:   []byte(strings.Replace(minimalYAML, "...", "unexpectedKey: true\n...", 1)),
			wantErr: "unexpectedKey",
		},
		{
			name: "YAML unknown nested peer privateKey field",
			input: []byte(strings.Replace(minimalYAML, "peers: []",
				"peers:\n    - name: laptop\n      publicKey: "+testWGPublicKey(t, 2)+"\n      privateKey: "+testWGPublicKey(t, 3)+"\n      address: 10.99.0.10/32", 1)),
			wantErr: "privateKey",
		},
		{
			name:    "YAML duplicate key",
			input:   []byte(strings.Replace(minimalYAML, "kind: ClusterSpec", "kind: ClusterSpec\nkind: ClusterSpec", 1)),
			wantErr: "already defined",
		},
		{
			name:    "YAML trailing second document",
			input:   []byte(minimalYAML + "---\napiVersion: berth.io/v1alpha1\n"),
			wantErr: "trailing YAML",
		},
		{name: "invalid JSON syntax", input: []byte(`{"apiVersion":`), wantErr: "decode JSON"},
		{name: "unquoted YAML flow object fails JSON syntax", input: []byte(`{apiVersion: berth.io/v1alpha1}`), wantErr: "decode JSON"},
		{
			name:    "JSON unknown top-level field",
			input:   bytes.Replace(fullJSON, []byte(`"kind": "ClusterSpec",`), []byte(`"kind": "ClusterSpec", "extra": 1,`), 1),
			wantErr: "not found",
		},
		{
			name:    "JSON case-folded top-level key rejected",
			input:   bytes.Replace(fullJSON, []byte(`"apiVersion":`), []byte(`"APIVERSION":`), 1),
			wantErr: "APIVERSION",
		},
		{
			name:    "JSON case-folded nested key rejected",
			input:   bytes.Replace(fullJSON, []byte(`"macAddress":`), []byte(`"MacAddress":`), 1),
			wantErr: "MacAddress",
		},
		{
			name:    "JSON duplicate top-level key rejected",
			input:   bytes.Replace(fullJSON, []byte(`"kind": "ClusterSpec",`), []byte(`"kind": "ClusterSpec", "kind": "ClusterSpec",`), 1),
			wantErr: "already defined",
		},
		{
			name:    "JSON duplicate nested key rejected",
			input:   bytes.Replace(fullJSON, []byte(`"lanCIDR": "192.0.2.0/24",`), []byte(`"lanCIDR": "192.0.2.0/24", "lanCIDR": "198.51.100.0/24",`), 1),
			wantErr: "already defined",
		},
		{
			name:    "JSON unknown nested peer presharedKey field",
			input:   bytes.Replace(fullJSON, []byte(`"name": "workstation-a",`), []byte(`"name": "workstation-a", "presharedKey": "abc",`), 1),
			wantErr: "presharedKey",
		},
		{
			name:    "JSON trailing second object",
			input:   append(append([]byte{}, fullJSON...), []byte(`{"extra": true}`)...),
			wantErr: "trailing JSON",
		},
		{
			name:    "JSON trailing syntax garbage",
			input:   append(append([]byte{}, fullJSON...), []byte(`garbage`)...),
			wantErr: "trailing JSON",
		},
		{
			name:    "valid syntax failing semantic validation",
			input:   []byte(strings.Replace(minimalYAML, "192.0.2.0/24", "10.99.0.0/24", 1)),
			wantErr: "overlaps",
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadBytes(tc.input)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()

	t.Run("loads valid YAML file", func(t *testing.T) {
		p := filepath.Join(dir, "spec.yaml")
		content := "apiVersion: berth.io/v1alpha1\nkind: ClusterSpec\nmetadata:\n  name: mini\n" +
			"vm:\n  macAddress: \"52:54:00:0a:0b:0c\"\n  ubuntuReleaseDate: \"20261201\"\n" +
			"kubernetes:\n  versions:\n    k3s: v1.37.3+k3s1\n    cilium: v1.20.5\n    coreDNS: 1.12.1\n    localPathProvisioner: v0.0.31\n" +
			"network:\n  lanCIDR: 192.0.2.0/24\n"
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))

		spec, err := LoadFile(p)
		require.NoError(t, err)
		assert.Equal(t, "mini", spec.Metadata.Name)
	})

	t.Run("loads valid JSON file", func(t *testing.T) {
		p := filepath.Join(dir, "cluster-spec.json")
		full := fullValidSpec(t)
		raw, err := full.MarshalCanonicalJSON()
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(p, raw, 0o600))

		spec, err := LoadFile(p)
		require.NoError(t, err)
		assert.Equal(t, "berth", spec.Metadata.Name)
		assert.Len(t, spec.Network.ExposedServices, 2)
	})

	t.Run("rejects empty path", func(t *testing.T) {
		_, err := LoadFile("")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must not be empty")
	})

	t.Run("rejects missing file", func(t *testing.T) {
		_, err := LoadFile(filepath.Join(dir, "missing.yaml"))
		require.Error(t, err)
	})

	t.Run("rejects directory", func(t *testing.T) {
		_, err := LoadFile(dir)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "regular file")
	})

	t.Run("rejects symlink", func(t *testing.T) {
		target := filepath.Join(dir, "target.json")
		def := DefaultSpec()
		raw, err := def.MarshalCanonicalJSON()
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(target, raw, 0o600))

		link := filepath.Join(dir, "link.json")
		require.NoError(t, os.Symlink(target, link))

		_, err = LoadFile(link)
		require.Error(t, err)
	})

	t.Run("rejects FIFO named pipe without blocking", func(t *testing.T) {
		fifo := filepath.Join(dir, "spec.fifo")
		require.NoError(t, unix.Mkfifo(fifo, 0o600))
		t.Cleanup(func() { _ = os.Remove(fifo) })

		_, err := LoadFile(fifo)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "regular file")
	})

	t.Run("rejects oversized file", func(t *testing.T) {
		big := filepath.Join(dir, "oversized.yaml")
		require.NoError(t, os.WriteFile(big, bytes.Repeat([]byte("a"), maxSpecBytes+16), 0o600))

		_, err := LoadFile(big)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeds")
	})
}

func TestLoadPersisted(t *testing.T) {
	dir := t.TempDir()
	full := fullValidSpec(t)
	raw, err := full.MarshalCanonicalJSON()
	require.NoError(t, err)

	for _, mode := range []os.FileMode{0o600, 0o400} {
		t.Run("accepts strict mode "+mode.String(), func(t *testing.T) {
			p := filepath.Join(dir, "ok-"+mode.String()+".json")
			require.NoError(t, os.WriteFile(p, raw, 0o600))
			require.NoError(t, os.Chmod(p, mode))

			spec, err := LoadPersisted(p)
			require.NoError(t, err)
			assert.Equal(t, full.Metadata.Name, spec.Metadata.Name)
		})
	}

	for _, mode := range []os.FileMode{0o640, 0o644, 0o604, 0o620, 0o602} {
		t.Run("rejects permissive mode "+mode.String(), func(t *testing.T) {
			p := filepath.Join(dir, "bad-"+mode.String()+".json")
			require.NoError(t, os.WriteFile(p, raw, 0o600))
			require.NoError(t, os.Chmod(p, mode))

			_, err := LoadPersisted(p)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "permissive mode")
		})
	}

	t.Run("rejects symlink", func(t *testing.T) {
		target := filepath.Join(dir, "persisted-target.json")
		require.NoError(t, os.WriteFile(target, raw, 0o600))
		link := filepath.Join(dir, "persisted-link.json")
		require.NoError(t, os.Symlink(target, link))

		_, err := LoadPersisted(link)
		require.Error(t, err)
	})

	t.Run("rejects directory", func(t *testing.T) {
		_, err := LoadPersisted(dir)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "regular file")
	})

	t.Run("validatePersistedCustody enforces root uid when euid is 0", func(t *testing.T) {
		cases := []struct {
			name    string
			perm    os.FileMode
			uid     uint32
			euid    int
			wantErr string
		}{
			{name: "root owned 0600 as root", perm: 0o600, uid: 0, euid: 0},
			{name: "root owned 0400 as root", perm: 0o400, uid: 0, euid: 0},
			{name: "non-root owned 0600 as non-root", perm: 0o600, uid: 501, euid: 501},
			{name: "non-root owned 0600 as root rejected", perm: 0o600, uid: 501, euid: 0, wantErr: "must be uid 0"},
			{name: "root owned 0640 as root rejected", perm: 0o640, uid: 0, euid: 0, wantErr: "permissive mode"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := validatePersistedCustody("/var/db/berth/cluster-spec.json", tc.perm, tc.uid, tc.euid)
				if tc.wantErr == "" {
					require.NoError(t, err)
					return
				}
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
			})
		}
	})
}

func TestMarshalCanonicalJSONRejectsInvalidSpec(t *testing.T) {
	spec := DefaultSpec()
	spec.APIVersion = "berth.io/v999"

	_, err := spec.MarshalCanonicalJSON()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot marshal invalid cluster spec")
}
