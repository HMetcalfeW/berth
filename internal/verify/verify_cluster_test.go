package verify_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/cni"
	"berth.io/berth/internal/config"
	"berth.io/berth/internal/distro"
	"berth.io/berth/internal/pki"
	"berth.io/berth/internal/security"
	"berth.io/berth/internal/transport"
	"berth.io/berth/internal/verify"
	"berth.io/berth/internal/vm"
)

type fakeK8sApplier struct {
	readyzErr error
	objects   map[string][]byte
	getErrs   map[string]error
	closed    bool
}

func newFakeK8sApplier() *fakeK8sApplier {
	return &fakeK8sApplier{
		objects: make(map[string][]byte),
		getErrs: make(map[string]error),
	}
}

func (f *fakeK8sApplier) Readyz(_ context.Context) error {
	return f.readyzErr
}

func (f *fakeK8sApplier) ApplyManifest(_ context.Context, _ []byte) error { return nil }

func (f *fakeK8sApplier) GetObject(_ context.Context, apiPath string) ([]byte, error) {
	if err, ok := f.getErrs[apiPath]; ok {
		return nil, err
	}
	data, ok := f.objects[apiPath]
	if !ok {
		return nil, &distro.APIStatusError{
			Method:     http.MethodGet,
			Path:       apiPath,
			StatusCode: http.StatusNotFound,
			Body:       "not found",
		}
	}
	return data, nil
}

func (f *fakeK8sApplier) PatchJSONMerge(_ context.Context, _ string, _ []byte) error { return nil }
func (f *fakeK8sApplier) PatchConfigMapData(_ context.Context, _, _ string, _ map[string]string) error {
	return nil
}
func (f *fakeK8sApplier) PatchDeploymentPodAnnotation(_ context.Context, _, _, _, _ string) error {
	return nil
}
func (f *fakeK8sApplier) WaitDeploymentReady(_ context.Context, _, _ string, _ time.Duration) error {
	return nil
}
func (f *fakeK8sApplier) WaitDaemonSetReady(_ context.Context, _, _ string, _ time.Duration) error {
	return nil
}
func (f *fakeK8sApplier) CloseIdleConnections() { f.closed = true }

func (f *fakeK8sApplier) setJSON(t *testing.T, apiPath string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	f.objects[apiPath] = b
}

func (f *fakeK8sApplier) loadYAMLDocs(t *testing.T, yamlText string) {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(yamlText))
	for {
		var raw map[string]any
		err := dec.Decode(&raw)
		if err != nil {
			break
		}
		if len(raw) == 0 {
			continue
		}
		apiPath := apiPathFromManifest(t, raw)
		f.setJSON(t, apiPath, raw)
	}
}

func apiPathFromManifest(t *testing.T, obj map[string]any) string {
	t.Helper()
	apiVer, _ := obj["apiVersion"].(string)
	kind, _ := obj["kind"].(string)
	meta, _ := obj["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	ns, _ := meta["namespace"].(string)

	prefix := "/apis/" + apiVer
	if apiVer == "v1" {
		prefix = "/api/v1"
	}
	type kindSpec struct {
		plural     string
		namespaced bool
	}
	table := map[string]kindSpec{
		"Namespace":                        {plural: "namespaces", namespaced: false},
		"PersistentVolume":                 {plural: "persistentvolumes", namespaced: false},
		"StorageClass":                     {plural: "storageclasses", namespaced: false},
		"ServiceAccount":                   {plural: "serviceaccounts", namespaced: true},
		"ConfigMap":                        {plural: "configmaps", namespaced: true},
		"Secret":                           {plural: "secrets", namespaced: true},
		"Service":                          {plural: "services", namespaced: true},
		"Deployment":                       {plural: "deployments", namespaced: true},
		"DaemonSet":                        {plural: "daemonsets", namespaced: true},
		"ClusterRole":                      {plural: "clusterroles", namespaced: false},
		"ClusterRoleBinding":               {plural: "clusterrolebindings", namespaced: false},
		"Role":                             {plural: "roles", namespaced: true},
		"RoleBinding":                      {plural: "rolebindings", namespaced: true},
		"NetworkPolicy":                    {plural: "networkpolicies", namespaced: true},
		"CiliumLoadBalancerIPPool":         {plural: "ciliumloadbalancerippools", namespaced: false},
		"CiliumClusterwideNetworkPolicy":   {plural: "ciliumclusterwidenetworkpolicies", namespaced: false},
		"CiliumNetworkPolicy":              {plural: "ciliumnetworkpolicies", namespaced: true},
		"ValidatingAdmissionPolicy":        {plural: "validatingadmissionpolicies", namespaced: false},
		"ValidatingAdmissionPolicyBinding": {plural: "validatingadmissionpolicybindings", namespaced: false},
	}
	spec, ok := table[kind]
	require.True(t, ok, "unsupported manifest kind %q in test fixture", kind)
	if spec.namespaced {
		return prefix + "/namespaces/" + ns + "/" + spec.plural + "/" + name
	}
	return prefix + "/" + spec.plural + "/" + name
}

func makeTestServerCAAndKubeconfig(
	t *testing.T,
	now time.Time,
	cn, org string,
	ttl time.Duration,
) (caPEM, kubeconfigYAML []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "k3s-server-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("10.99.0.1")},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cliTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{org}},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	require.NoError(t, err)
	cliCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER})
	cliKeyDER, err := x509.MarshalPKCS8PrivateKey(cliKey)
	require.NoError(t, err)
	cliKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: cliKeyDER})

	kc := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: berth
  cluster:
    server: https://10.99.0.1:6443
    certificate-authority-data: %s
contexts:
- name: berth-operator
  context:
    cluster: berth
    user: berth-operator
current-context: berth-operator
users:
- name: berth-operator
  user:
    client-certificate-data: %s
    client-key-data: %s
`, base64.StdEncoding.EncodeToString(caPEM),
		base64.StdEncoding.EncodeToString(cliCertPEM),
		base64.StdEncoding.EncodeToString(cliKeyPEM))
	return caPEM, []byte(kc)
}

var (
	baseClusterCryptoOnce sync.Once
	baseServerCAPEM       []byte
	baseKubeconfigYAML    []byte
	baseEdgeCACertPEM     []byte
	baseEdgeCAKeyPEM      []byte
)

func ensureBaseClusterCrypto(t *testing.T, spec *config.ClusterSpec) {
	t.Helper()
	baseClusterCryptoOnce.Do(func() {
		now := time.Now().UTC()
		baseServerCAPEM, baseKubeconfigYAML = makeTestServerCAAndKubeconfig(t, now, distro.OperatorCommonName, distro.OperatorGroup, 6*time.Hour)
		edgeCA, err := pki.InitRootCA(spec, now)
		require.NoError(t, err)
		baseEdgeCACertPEM = edgeCA.CertPEM
		baseEdgeCAKeyPEM = edgeCA.KeyPEM
	})
}

func populateClusterFixture(t *testing.T, fx *verifyFixture) {
	t.Helper()
	ensureBaseClusterCrypto(t, fx.spec)
	writeFileWithMode(t, fx.transportPaths.K8sAPICA, baseServerCAPEM, 0o600)

	fx.guestKubeconfOut = string(baseKubeconfigYAML)
	fx.guestAuditDirOut = "  File: /var/log/kubernetes\nAccess: (2750/drwxr-s---)  Uid: (    0/    root)   Gid: (  998/berth-audit)\n"
	fx.guestAuditLogOut = "  File: /var/log/kubernetes/audit.log\nAccess: (0640/-rw-r-----)  Uid: (    0/    root)   Gid: (  998/berth-audit)\n"

	k3sCfg, err := distro.RenderK3sConfig(fx.spec)
	require.NoError(t, err)
	fx.guestK3sCfgOut = k3sCfg

	auditPol, err := distro.RenderAuditPolicy()
	require.NoError(t, err)
	fx.guestAuditPolOut = auditPol

	fx.guestPSACfgOut = security.RenderPSAConfig()
	fx.guestSecretboxOut = "secretbox_header_present=yes\n"
	fx.guestDiagOut = realisticGuestDiag(fx.spec)

	fx.k8s = buildPassingClusterObjects(t, fx.spec)

	// Seed offline Edge Root CA in default stateDir/pki so V-B-PKI passes under SuiteAll.
	pkiDir := filepath.Join(fx.vmPaths.StateDir, "pki")
	require.NoError(t, os.MkdirAll(pkiDir, 0o750))
	writeFileWithMode(t, filepath.Join(pkiDir, pki.CACertFilename), baseEdgeCACertPEM, pki.CertFileMode)
	writeFileWithMode(t, filepath.Join(pkiDir, pki.CAKeyFilename), baseEdgeCAKeyPEM, pki.CAKeyFileMode)
}

func realisticGuestDiag(spec *config.ClusterSpec) string {
	nftOut, _ := transport.RenderGuestNFTables(spec, transport.GuestKeys{})
	return strings.Join([]string{
		"=== nftables ===",
		nftOut,
		"=== cilium-nat ===",
		"table ip nat {",
		"\tchain CILIUM_POST_nat {",
		"\t\tcounter packets 0 bytes 0 masquerade",
		"\t}",
		"}",
		"=== bpftool net ===",
		"xdp:",
		"",
		"tc:",
		"wg0(3) clsact/ingress cil_from_netdev-wg0 id 42",
		"wg0(3) clsact/egress cil_to_netdev-wg0 id 43",
		"",
		"tcx:",
		"wg0(3) tcx/ingress cil_from_netdev prog_id 42 link_id 7",
		"",
		"flow_dissector:",
		"",
		"=== wireguard ===",
		"interface: wg0",
	}, "\n") + "\n"
}

func buildPassingClusterObjects(t *testing.T, spec *config.ClusterSpec) *fakeK8sApplier {
	t.Helper()
	k8s := newFakeK8sApplier()
	lease := transport.LeaseTuple{
		BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
		VMNetGateway: netip.MustParseAddr("192.168.64.1"),
		VMIP:         netip.MustParseAddr("192.168.64.2"),
	}

	coreYAML, err := distro.RenderCoreDNSManifests(spec, lease.VMNetGateway, "")
	require.NoError(t, err)
	k8s.loadYAMLDocs(t, coreYAML)

	lpYAML, err := distro.RenderLocalPathManifests(spec)
	require.NoError(t, err)
	k8s.loadYAMLDocs(t, lpYAML)

	pvYAML, err := distro.RenderStaticLocalPVs(spec)
	require.NoError(t, err)
	k8s.loadYAMLDocs(t, pvYAML)

	nsYAML, err := security.RenderNamespacePSAManifests(spec)
	require.NoError(t, err)
	k8s.loadYAMLDocs(t, nsYAML)

	polYAML, err := cni.RenderAllPolicies(spec, lease)
	require.NoError(t, err)
	k8s.loadYAMLDocs(t, string(polYAML))

	expVAP, err := security.RenderServiceExposureVAP(spec)
	require.NoError(t, err)
	k8s.loadYAMLDocs(t, expVAP)

	lockVAP, err := security.RenderPolicyLockVAP(spec)
	require.NoError(t, err)
	k8s.loadYAMLDocs(t, lockVAP)

	// Mark Cilium DaemonSet and core Deployments Ready.
	k8s.setJSON(t, "/apis/apps/v1/namespaces/kube-system/daemonsets/cilium", map[string]any{
		"metadata": map[string]any{"name": "cilium", "generation": 1},
		"status": map[string]any{
			"observedGeneration":     1,
			"desiredNumberScheduled": 1,
			"updatedNumberScheduled": 1,
			"numberReady":            1,
			"numberAvailable":        1,
		},
	})
	k8s.setJSON(t, "/apis/apps/v1/namespaces/kube-system/deployments/cilium-operator", readyDeploymentDoc("cilium-operator"))

	// Patch CoreDNS and local-path-provisioner Deployments with ready status while preserving full spec/volumes.
	markDeploymentReady(t, k8s, "/apis/apps/v1/namespaces/kube-system/deployments/coredns")
	markDeploymentReady(t, k8s, "/apis/apps/v1/namespaces/kube-system/deployments/local-path-provisioner")
	return k8s
}

func readyDeploymentDoc(name string) map[string]any {
	return map[string]any{
		"metadata": map[string]any{"name": name, "generation": 1},
		"spec":     map[string]any{"replicas": 1},
		"status": map[string]any{
			"observedGeneration": 1,
			"updatedReplicas":    1,
			"readyReplicas":      1,
			"availableReplicas":  1,
		},
	}
}

func markDeploymentReady(t *testing.T, k8s *fakeK8sApplier, apiPath string) {
	t.Helper()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(k8s.objects[apiPath], &doc))
	meta, _ := doc["metadata"].(map[string]any)
	meta["generation"] = 1
	doc["status"] = map[string]any{
		"observedGeneration": 1,
		"updatedReplicas":    1,
		"readyReplicas":      1,
		"availableReplicas":  1,
	}
	k8s.setJSON(t, apiPath, doc)
}

func rewriteFixtureSpec(t *testing.T, fx *verifyFixture, mutate func(s *config.ClusterSpec)) {
	t.Helper()
	mutate(fx.spec)
	fx.spec.ApplyDefaults()
	specBytes, err := fx.spec.MarshalCanonicalJSON()
	require.NoError(t, err)
	writeFileWithMode(t, fx.vmPaths.ClusterSpecPath(), specBytes, 0o600)
	fx.k8s = buildPassingClusterObjects(t, fx.spec)
}

func TestGateVBK8S(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture, v *verify.Verifier)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "healthy k3s, Cilium wg0-only BPF, and core workloads pass",
			wantPass: true,
		},
		{
			name: "lazy k8s client construction via K8sClientFactory passes and closes idle conns",
			mutate: func(_ *testing.T, fx *verifyFixture, v *verify.Verifier) {
				v.K8sClient = nil
				v.K8sClientFactory = func(_ *config.ClusterSpec, caPEM, kcYAML []byte) (distro.K8sApplier, error) {
					if len(caPEM) == 0 || len(kcYAML) == 0 {
						return nil, errors.New("missing CA or kubeconfig")
					}
					return fx.k8s, nil
				}
			},
			wantPass: true,
		},
		{
			name: "CheckOwnership passes on 0600 root:wheel k8s-api-ca.pem",
			mutate: func(_ *testing.T, fx *verifyFixture, v *verify.Verifier) {
				v.CheckOwnership = true
				v.ExpectedIdentity = vm.HostIdentity{RootUID: 0, WheelGID: 0, ServiceUID: 300, ServiceGID: 300}
				v.Stat = ownershipStatWrapper(v.Stat, map[string]*syscall.Stat_t{
					fx.transportPaths.K8sAPICA: {Uid: 0, Gid: 0},
				})
			},
			wantPass: true,
		},
		{
			name: "permissive k8s-api-ca.pem mode fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				chmodForTest(t, fx.transportPaths.K8sAPICA, 0o644)
			},
			wantErrSub: "0600",
		},
		{
			name: "invalid server CA PEM fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				writeFileWithMode(t, fx.transportPaths.K8sAPICA, []byte("not-a-cert\n"), 0o600)
			},
			wantErrSub: "validate k8s server CA",
		},
		{
			name: "readyz failure fails gate",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.k8s.readyzErr = errors.New("connection refused")
			},
			wantErrSub: "/readyz",
		},
		{
			name: "wrong kube-system PSA enforce label fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				fx.k8s.setJSON(t, "/api/v1/namespaces/kube-system", map[string]any{
					"metadata": map[string]any{
						"labels": map[string]string{
							security.PSALabelEnforce: "restricted",
							security.PSALabelWarn:    "restricted",
							security.PSALabelAudit:   "restricted",
						},
					},
				})
			},
			wantErrSub: "namespace/kube-system",
		},
		{
			name: "unready cilium DaemonSet fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/apps/v1/namespaces/kube-system/daemonsets/cilium", map[string]any{
					"metadata": map[string]any{"generation": 2},
					"status": map[string]any{
						"observedGeneration":     2,
						"desiredNumberScheduled": 1,
						"updatedNumberScheduled": 1,
						"numberReady":            0,
						"numberAvailable":        0,
					},
				})
			},
			wantErrSub: "DaemonSet kube-system/cilium not ready",
		},
		{
			name: "unready coredns Deployment fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/apps/v1/namespaces/kube-system/deployments/coredns", map[string]any{
					"metadata": map[string]any{"generation": 1},
					"spec":     map[string]any{"replicas": 1},
					"status": map[string]any{
						"observedGeneration": 1,
						"updatedReplicas":    1,
						"readyReplicas":      0,
						"availableReplicas":  0,
					},
				})
			},
			wantErrSub: "deployment kube-system/coredns not ready",
		},
		{
			name: "bpftool net accepts bpf_netdev/from-netdev/to-netdev names on wg0",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.guestDiagOut = strings.ReplaceAll(fx.guestDiagOut, "cil_from_netdev-wg0", "bpf_netdev.o:[from-netdev]")
				fx.guestDiagOut = strings.ReplaceAll(fx.guestDiagOut, "cil_to_netdev-wg0", "bpf_netdev.o:[to-netdev]")
				fx.guestDiagOut = strings.ReplaceAll(fx.guestDiagOut, "cil_from_netdev", "from-netdev")
			},
			wantPass: true,
		},
		{
			name: "BPF program attached to eth0 fails",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.guestDiagOut = strings.Replace(
					fx.guestDiagOut,
					"wg0(3) clsact/ingress cil_from_netdev-wg0 id 42",
					"eth0(2) clsact/ingress cil_from_netdev-eth0 id 41\nwg0(3) clsact/ingress cil_from_netdev-wg0 id 42",
					1,
				)
			},
			wantErrSub: "forbidden tc BPF attachment on eth0",
		},
		{
			name: "missing wg0 Cilium BPF attachment fails",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.guestDiagOut = strings.Join([]string{
					"=== nftables ===",
					"table inet berth {",
					"\tchain input {",
					"\t\tiifname \"lxc*\" meta mark & 0x00000f00 == 0x00000200 accept",
					"\t}",
					"\tchain output {",
					"\t\toifname \"lxc*\" meta mark & 0x00000f00 == 0x00000b00 accept",
					"\t}",
					"}",
					"=== cilium-nat ===",
					"table ip nat {\n\tchain CILIUM_POST_nat {\n\t}\n}",
					"=== bpftool net ===",
					"xdp:",
					"tc:",
					"tcx:",
				}, "\n") + "\n"
			},
			wantErrSub: "no active Cilium BPF attachment on wg0",
		},
		{
			name: "missing Cilium proxy nft marks fails",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.guestDiagOut = strings.Join([]string{
					"=== nftables ===",
					"table inet berth {",
					"\tchain input {",
					"\t}",
					"\tchain output {",
					"\t}",
					"}",
					"=== cilium-nat ===",
					"table ip nat {\n\tchain CILIUM_POST_nat {\n\t}\n}",
					"=== bpftool net ===",
					"tc:",
					"wg0(3) clsact/ingress cil_from_netdev-wg0 id 42",
				}, "\n") + "\n"
			},
			wantErrSub: "chain-scoped Cilium proxy marks",
		},
		{
			name: "swapped Cilium proxy nft marks across input/output chains fails",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.guestDiagOut = strings.Join([]string{
					"=== nftables ===",
					"table inet berth {",
					"\tchain input {",
					"\t\tiifname \"lxc*\" meta mark & 0x00000f00 == 0x00000b00 accept",
					"\t}",
					"\tchain output {",
					"\t\toifname \"lxc*\" meta mark & 0x00000f00 == 0x00000200 accept",
					"\t}",
					"}",
					"=== cilium-nat ===",
					"table ip nat {\n\tchain CILIUM_POST_nat {\n\t}\n}",
					"=== bpftool net ===",
					"tc:",
					"wg0(3) clsact/ingress cil_from_netdev-wg0 id 42",
				}, "\n") + "\n"
			},
			wantErrSub: "chain-scoped Cilium proxy marks",
		},
		{
			name: "Cilium proxy nft marks in wrong table fails",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.guestDiagOut = strings.Join([]string{
					"=== nftables ===",
					"table inet decoy {",
					"\tchain input {",
					"\t\tiifname \"lxc*\" meta mark & 0x00000f00 == 0x00000200 accept",
					"\t}",
					"\tchain output {",
					"\t\toifname \"lxc*\" meta mark & 0x00000f00 == 0x00000b00 accept",
					"\t}",
					"}",
					"=== cilium-nat ===",
					"table ip nat {\n\tchain CILIUM_POST_nat {\n\t}\n}",
					"=== bpftool net ===",
					"tc:",
					"wg0(3) clsact/ingress cil_from_netdev-wg0 id 42",
				}, "\n") + "\n"
			},
			wantErrSub: "missing table inet berth",
		},
		{
			name: "missing CILIUM_POST_nat chain in cilium-nat fails",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.guestDiagOut = strings.Replace(fx.guestDiagOut, "chain CILIUM_POST_nat", "chain OTHER_nat", 1)
			},
			wantErrSub: "missing chain CILIUM_POST_nat",
		},
		{
			name: "cilium-nat in wrong table fails",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.guestDiagOut = strings.Replace(fx.guestDiagOut, "table ip nat {", "table ip decoy {", 1)
			},
			wantErrSub: "missing table ip nat",
		},
		{
			name: "missing cilium-nat section fails",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.guestDiagOut = strings.Replace(fx.guestDiagOut, "=== cilium-nat ===", "=== ignored-nat ===", 1)
			},
			wantErrSub: "missing cilium-nat section",
		},
		{
			name: "guest diag SSH error fails",
			mutate: func(_ *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				fx.guestDiagErr = errors.New("diag failed")
			},
			wantErrSub: "collect guest diagnostics",
		},
		{
			name: "lazy k8s client factory error fails",
			mutate: func(_ *testing.T, _ *verifyFixture, v *verify.Verifier) {
				v.K8sClient = nil
				v.K8sClientFactory = func(_ *config.ClusterSpec, _, _ []byte) (distro.K8sApplier, error) {
					return nil, errors.New("factory boom")
				}
			},
			wantErrSub: "factory boom",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			v := fx.verifier()
			if tc.mutate != nil {
				tc.mutate(t, fx, v)
			}
			rep, err := v.Run(context.Background(), verify.GateVBK8S)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status, rep.Results[0].Error)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}

func TestGateVN3(t *testing.T) {
	addExposedService := func(t *testing.T, fx *verifyFixture) {
		t.Helper()
		rewriteFixtureSpec(t, fx, func(s *config.ClusterSpec) {
			s.Network.ExposedServices = []config.ExposedServiceSpec{{
				Name:                  "api-gw",
				VIP:                   "10.99.1.10",
				Ports:                 []config.ServicePortSpec{{Port: 443, TargetPort: "8443", Protocol: "TCP"}},
				Selector:              map[string]string{"app": "api-gw"},
				BackendNamespace:      "apps",
				BackendServiceAccount: "api-gw-sa",
				DNSName:               "api-gw.cluster.internal",
				AllowedPeerCIDRs:      []string{"10.99.0.10/32"},
			}}
		})
	}

	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "baseline LB-IPAM, CCNPs, and default-deny policies pass",
			wantPass: true,
		},
		{
			name: "exposed service deny and allow policy pairs pass",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				addExposedService(t, fx)
			},
			wantPass: true,
		},
		{
			name: "LB-IPAM pool only at legacy v2alpha1 fails (strictly cilium.io/v2 required)",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				v2Path := "/apis/cilium.io/v2/ciliumloadbalancerippools/" + cni.LBIPPoolName
				v2alpha1Path := "/apis/cilium.io/v2alpha1/ciliumloadbalancerippools/" + cni.LBIPPoolName
				fx.k8s.objects[v2alpha1Path] = fx.k8s.objects[v2Path]
				delete(fx.k8s.objects, v2Path)
			},
			wantErrSub: "CiliumLoadBalancerIPPool/berth-vip-pool",
		},
		{
			name: "missing LB-IPAM pool fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				delete(fx.k8s.objects, "/apis/cilium.io/v2/ciliumloadbalancerippools/"+cni.LBIPPoolName)
			},
			wantErrSub: "CiliumLoadBalancerIPPool/berth-vip-pool",
		},
		{
			name: "wrong LB-IPAM pool CIDR fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumloadbalancerippools/"+cni.LBIPPoolName, map[string]any{
					"spec": map[string]any{
						"blocks":          []map[string]string{{"cidr": "10.99.2.0/24"}},
						"serviceSelector": map[string]any{"matchLabels": map[string]string{cni.ExposureServiceLabelKey: cni.ExposureServiceLabelVal}},
					},
				})
			},
			wantErrSub: "missing expected VIP pool CIDR",
		},
		{
			name: "wrong LB-IPAM serviceSelector fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumloadbalancerippools/"+cni.LBIPPoolName, map[string]any{
					"spec": map[string]any{
						"blocks":          []map[string]string{{"cidr": fx.spec.Network.VIPPoolCIDR}},
						"serviceSelector": map[string]any{"matchLabels": map[string]string{"other": "true"}},
					},
				})
			},
			wantErrSub: "serviceSelector",
		},
		{
			name: "deny-external-ingress covering 0.0.0.0/0 with /32 host except passes",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyExternalIngressCCNPName, map[string]any{
					"specs": []map[string]any{
						{
							"endpointSelector": map[string]any{
								"matchExpressions": []map[string]any{
									{"key": "k8s:io.kubernetes.pod.namespace", "operator": "Exists"},
								},
							},
							"enableDefaultDeny": map[string]bool{"ingress": false},
							"ingressDeny": []map[string]any{
								{"fromCIDRSet": []map[string]any{{"cidr": "0.0.0.0/0", "except": []string{"10.99.0.1/32"}}}},
							},
						},
					},
				})
			},
			wantPass: true,
		},
		{
			name: "deny-external-ingress missing enableDefaultDeny.ingress=false fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyExternalIngressCCNPName, map[string]any{
					"specs": []map[string]any{
						{"ingressDeny": []map[string]any{{"fromEntities": []string{"world"}}}},
					},
				})
			},
			wantErrSub: "enableDefaultDeny.ingress=false",
		},
		{
			name: "deny-external-ingress unscoped endpointSelector fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyExternalIngressCCNPName, map[string]any{
					"specs": []map[string]any{
						{
							"endpointSelector":  map[string]any{},
							"enableDefaultDeny": map[string]bool{"ingress": false},
							"ingressDeny":       []map[string]any{{"fromCIDRSet": []map[string]any{{"cidr": "0.0.0.0/0"}}}},
						},
					},
				})
			},
			wantErrSub: "endpointSelector must scope",
		},
		{
			name: "deny-external-ingress rejecting 0.0.0.0/0 inside except fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyExternalIngressCCNPName, map[string]any{
					"specs": []map[string]any{
						{
							"endpointSelector": map[string]any{
								"matchExpressions": []map[string]any{
									{"key": "k8s:io.kubernetes.pod.namespace", "operator": "Exists"},
								},
							},
							"enableDefaultDeny": map[string]bool{"ingress": false},
							"ingressDeny": []map[string]any{
								{"fromCIDRSet": []map[string]any{{"cidr": "0.0.0.0/0", "except": []string{"0.0.0.0/0"}}}},
							},
						},
					},
				})
			},
			wantErrSub: "strict subset",
		},
		{
			name: "deny-external-ingress non-subset except fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyExternalIngressCCNPName, map[string]any{
					"specs": []map[string]any{
						{
							"endpointSelector": map[string]any{
								"matchExpressions": []map[string]any{
									{"key": "k8s:io.kubernetes.pod.namespace", "operator": "Exists"},
								},
							},
							"enableDefaultDeny": map[string]bool{"ingress": false},
							"ingressDeny": []map[string]any{
								{"fromCIDRSet": []map[string]any{{"cidr": "10.99.0.0/24", "except": []string{"192.0.2.1/32"}}}},
								{"fromEntities": []string{"world"}},
							},
						},
					},
				})
			},
			wantErrSub: "strict subset",
		},
		{
			name: "deny-external-ingress broad VPN /25 except fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyExternalIngressCCNPName, map[string]any{
					"specs": []map[string]any{
						{
							"endpointSelector": map[string]any{
								"matchExpressions": []map[string]any{
									{"key": "k8s:io.kubernetes.pod.namespace", "operator": "Exists"},
								},
							},
							"enableDefaultDeny": map[string]bool{"ingress": false},
							"ingressDeny": []map[string]any{
								{"fromCIDRSet": []map[string]any{
									{"cidr": "10.99.0.0/24", "except": []string{"10.99.0.0/25"}},
									{"cidr": fx.spec.Network.LANCIDR},
								}},
								{"fromEntities": []string{"world"}},
							},
						},
					},
				})
			},
			wantErrSub: "except must contain only 10.99.0.1/32",
		},
		{
			name: "deny-external-ingress broad bridge-subnet /25 except fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyExternalIngressCCNPName, map[string]any{
					"specs": []map[string]any{
						{
							"endpointSelector": map[string]any{
								"matchExpressions": []map[string]any{
									{"key": "k8s:io.kubernetes.pod.namespace", "operator": "Exists"},
								},
							},
							"enableDefaultDeny": map[string]bool{"ingress": false},
							"ingressDeny": []map[string]any{
								{"fromCIDRSet": []map[string]any{
									{"cidr": "10.99.0.0/24", "except": []string{"10.99.0.1/32"}},
									{"cidr": "192.168.64.0/24", "except": []string{"192.168.64.0/25"}},
									{"cidr": fx.spec.Network.LANCIDR},
								}},
								{"fromEntities": []string{"world"}},
							},
						},
					},
				})
			},
			wantErrSub: "must be a /32 host prefix",
		},
		{
			name: "deny-external-ingress LAN CIDR with /32 except fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyExternalIngressCCNPName, map[string]any{
					"specs": []map[string]any{
						{
							"endpointSelector": map[string]any{
								"matchExpressions": []map[string]any{
									{"key": "k8s:io.kubernetes.pod.namespace", "operator": "Exists"},
								},
							},
							"enableDefaultDeny": map[string]bool{"ingress": false},
							"ingressDeny": []map[string]any{
								{"fromCIDRSet": []map[string]any{
									{"cidr": "10.99.0.0/24", "except": []string{"10.99.0.1/32"}},
									{"cidr": fx.spec.Network.LANCIDR, "except": []string{"192.0.2.10/32"}},
								}},
								{"fromEntities": []string{"world"}},
							},
						},
					},
				})
			},
			wantErrSub: "must not declare except entries",
		},
		{
			name: "deny-external-ingress 0.0.0.0/0 with non-guestVPN VPN /32 except fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyExternalIngressCCNPName, map[string]any{
					"specs": []map[string]any{
						{
							"endpointSelector": map[string]any{
								"matchExpressions": []map[string]any{
									{"key": "k8s:io.kubernetes.pod.namespace", "operator": "Exists"},
								},
							},
							"enableDefaultDeny": map[string]bool{"ingress": false},
							"ingressDeny": []map[string]any{
								{"fromCIDRSet": []map[string]any{{"cidr": "0.0.0.0/0", "except": []string{"10.99.0.10/32"}}}},
							},
						},
					},
				})
			},
			wantErrSub: "inside VPN CIDR",
		},
		{
			name: "deny-external-ingress missing exposed namespace in NotIn catch-all fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				addExposedService(t, fx)
				var doc map[string]any
				ccnpPath := "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/" + cni.DenyExternalIngressCCNPName
				require.NoError(t, json.Unmarshal(fx.k8s.objects[ccnpPath], &doc))
				specs := doc["specs"].([]any)
				sp0 := specs[0].(map[string]any)
				sel := sp0["endpointSelector"].(map[string]any)
				sel["matchExpressions"] = []map[string]any{
					{"key": "k8s:io.kubernetes.pod.namespace", "operator": "Exists"},
					{"key": "k8s:io.kubernetes.pod.namespace", "operator": "NotIn", "values": []string{"other-ns"}},
				}
				fx.k8s.setJSON(t, ccnpPath, doc)
			},
			wantErrSub: "missing catch-all spec",
		},
		{
			name: "deny-external-ingress missing per-namespace deny spec for exposed namespace fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				addExposedService(t, fx)
				var doc map[string]any
				ccnpPath := "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/" + cni.DenyExternalIngressCCNPName
				require.NoError(t, json.Unmarshal(fx.k8s.objects[ccnpPath], &doc))
				specs := doc["specs"].([]any)
				doc["specs"] = specs[:1]
				fx.k8s.setJSON(t, ccnpPath, doc)
			},
			wantErrSub: "missing per-namespace external-ingress deny spec",
		},
		{
			name: "deny-external-ingress missing world entity and 0.0.0.0/0 fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyExternalIngressCCNPName, map[string]any{
					"specs": []map[string]any{
						{
							"endpointSelector": map[string]any{
								"matchExpressions": []map[string]any{
									{"key": "k8s:io.kubernetes.pod.namespace", "operator": "Exists"},
								},
							},
							"enableDefaultDeny": map[string]bool{"ingress": false},
							"ingressDeny": []map[string]any{
								{"fromCIDRSet": []map[string]any{{"cidr": "10.99.0.0/24", "except": []string{"10.99.0.1/32"}}}},
							},
						},
					},
				})
			},
			wantErrSub: "ingressDeny must cover",
		},
		{
			name: "deny-internal-egress with single spec fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyInternalEgressCCNPName, map[string]any{
					"specs": []map[string]any{
						{
							"enableDefaultDeny": map[string]bool{"egress": false},
							"egressDeny":        []map[string]any{{"toEntities": []string{"host"}}},
						},
					},
				})
			},
			wantErrSub: "2 ServiceAccount-partitioned specs",
		},
		{
			name: "deny-internal-egress missing ServiceAccount partition fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				var doc map[string]any
				ccnpPath := "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/" + cni.DenyInternalEgressCCNPName
				require.NoError(t, json.Unmarshal(fx.k8s.objects[ccnpPath], &doc))
				specs := doc["specs"].([]any)
				sp1 := specs[1].(map[string]any)
				sel := sp1["endpointSelector"].(map[string]any)
				delete(sel, "matchExpressions")
				fx.k8s.setJSON(t, ccnpPath, doc)
			},
			wantErrSub: "saPartition=false",
		},
		{
			name: "deny-internal-egress missing RFC1918 block fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				var doc map[string]any
				ccnpPath := "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/" + cni.DenyInternalEgressCCNPName
				require.NoError(t, json.Unmarshal(fx.k8s.objects[ccnpPath], &doc))
				specs := doc["specs"].([]any)
				sp0 := specs[0].(map[string]any)
				denies := sp0["egressDeny"].([]any)
				d0 := denies[0].(map[string]any)
				origSet := d0["toCIDRSet"].([]any)
				filtered := make([]any, 0, len(origSet))
				for _, entry := range origSet {
					m := entry.(map[string]any)
					if m["cidr"] == "172.16.0.0/12" {
						continue
					}
					filtered = append(filtered, entry)
				}
				d0["toCIDRSet"] = filtered
				fx.k8s.setJSON(t, ccnpPath, doc)
			},
			wantErrSub: "missing required private CIDR 172.16.0.0/12",
		},
		{
			name: "deny-internal-egress missing host/remote-node port 10250 deny fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				var doc map[string]any
				ccnpPath := "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/" + cni.DenyInternalEgressCCNPName
				require.NoError(t, json.Unmarshal(fx.k8s.objects[ccnpPath], &doc))
				specs := doc["specs"].([]any)
				sp0 := specs[0].(map[string]any)
				denies := sp0["egressDeny"].([]any)
				d1 := denies[1].(map[string]any)
				d1["toPorts"] = []map[string]any{
					{"ports": []map[string]string{{"port": "22", "protocol": "TCP"}}},
				}
				fx.k8s.setJSON(t, ccnpPath, doc)
			},
			wantErrSub: "TCP port 10250",
		},
		{
			name: "deny-internal-egress missing remote-node entity deny fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				var doc map[string]any
				ccnpPath := "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/" + cni.DenyInternalEgressCCNPName
				require.NoError(t, json.Unmarshal(fx.k8s.objects[ccnpPath], &doc))
				specs := doc["specs"].([]any)
				sp0 := specs[0].(map[string]any)
				denies := sp0["egressDeny"].([]any)
				d1 := denies[1].(map[string]any)
				d1["toEntities"] = []string{"host"}
				fx.k8s.setJSON(t, ccnpPath, doc)
			},
			wantErrSub: `entity "remote-node"`,
		},
		{
			name: "deny-internal-egress tampered 10.0.0.0/9 except outside allowed spec CIDRs fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				var doc map[string]any
				ccnpPath := "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/" + cni.DenyInternalEgressCCNPName
				require.NoError(t, json.Unmarshal(fx.k8s.objects[ccnpPath], &doc))
				specs := doc["specs"].([]any)
				sp0 := specs[0].(map[string]any)
				denies := sp0["egressDeny"].([]any)
				d0 := denies[0].(map[string]any)
				origSet := d0["toCIDRSet"].([]any)
				for _, entry := range origSet {
					m := entry.(map[string]any)
					if m["cidr"] == "10.0.0.0/8" {
						m["except"] = []string{"10.0.0.0/9"}
					}
				}
				fx.k8s.setJSON(t, ccnpPath, doc)
			},
			wantErrSub: "outside allowed spec CIDRs",
		},
		{
			name: "deny-internal-egress invalid except CIDR fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+cni.DenyInternalEgressCCNPName, map[string]any{
					"specs": []map[string]any{
						{
							"endpointSelector": map[string]any{
								"matchExpressions": []map[string]any{
									{"key": "k8s:io.kubernetes.pod.namespace", "operator": "Exists"},
								},
							},
							"enableDefaultDeny": map[string]bool{"egress": false},
							"egressDeny":        []map[string]any{{"toCIDRSet": []map[string]any{{"cidr": "10.0.0.0/8", "except": []string{"not-a-cidr"}}}}},
						},
						{
							"endpointSelector": map[string]any{
								"matchLabels": map[string]string{"k8s:io.kubernetes.pod.namespace": "kube-system"},
								"matchExpressions": []map[string]any{
									{"key": "k8s:io.cilium.k8s.policy.serviceaccount", "operator": "NotIn", "values": []string{"coredns"}},
								},
							},
							"enableDefaultDeny": map[string]bool{"egress": false},
							"egressDeny":        []map[string]any{{"toCIDRSet": []map[string]any{{"cidr": fx.spec.Network.LANCIDR}}}},
						},
					},
				})
			},
			wantErrSub: "invalid IPv4 except",
		},
		{
			name: "missing kube-system default-deny egress NetworkPolicy fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				delete(fx.k8s.objects, "/apis/networking.k8s.io/v1/namespaces/kube-system/networkpolicies/"+cni.DefaultDenyEgressNetPolName)
			},
			wantErrSub: "kube-system/berth-default-deny-egress",
		},
		{
			name: "default-deny egress NetworkPolicy with non-empty egress rule fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/networking.k8s.io/v1/namespaces/default/networkpolicies/"+cni.DefaultDenyEgressNetPolName, map[string]any{
					"spec": map[string]any{
						"podSelector": map[string]any{},
						"policyTypes": []string{"Egress"},
						"egress":      []map[string]any{{}},
					},
				})
			},
			wantErrSub: "empty egress rules",
		},
		{
			name: "missing exposed service allow CNP fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				addExposedService(t, fx)
				delete(fx.k8s.objects, "/apis/cilium.io/v2/namespaces/apps/ciliumnetworkpolicies/berth-allow-ingress-api-gw")
			},
			wantErrSub: "berth-allow-ingress-api-gw",
		},
		{
			name: "wrong exposed service allow CNP serviceAccount fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				addExposedService(t, fx)
				fx.k8s.setJSON(t, "/apis/cilium.io/v2/namespaces/apps/ciliumnetworkpolicies/berth-allow-ingress-api-gw", map[string]any{
					"spec": map[string]any{
						"endpointSelector": map[string]any{
							"matchLabels": map[string]string{
								"app":                                 "api-gw",
								"io.cilium.k8s.policy.serviceaccount": "wrong-sa",
							},
						},
						"ingress": []map[string]any{{}},
					},
				})
			},
			wantErrSub: "serviceAccount=",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			if tc.mutate != nil {
				tc.mutate(t, fx)
			}
			rep, err := fx.verifier().Run(context.Background(), verify.GateVN3)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status, rep.Results[0].Error)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}

func TestGateVBPerim(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "guest VPN-only 6443 bind, valid <=8h operator kubeconfig, and 2750 audit dir pass",
			wantPass: true,
		},
		{
			name: "wildcard IPv4 0.0.0.0:6443 listener fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSSOut = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
					`LISTEN 0 4096 0.0.0.0:6443 0.0.0.0:* users:(("k3s-server",pid=1100,fd=12))` + "\n"
			},
			wantErrSub: "disallowed address",
		},
		{
			name: "wildcard IPv6 [::]:6443 listener fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSSOut += `LISTEN 0 4096 [::]:6443 [::]:* users:(("k3s-server",pid=1100,fd=13))` + "\n"
			},
			wantErrSub: "disallowed address",
		},
		{
			name: "missing 6443 listener fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSSOut = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
					`LISTEN 0 128 10.99.0.1:22 0.0.0.0:* users:(("sshd",pid=912,fd=3))` + "\n"
			},
			wantErrSub: "not found",
		},
		{
			name: "ss-tlnp SSH error fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSSErr = errors.New("ss failed")
			},
			wantErrSub: "inspect guest TCP listeners",
		},
		{
			name: "berth-kubeconfig SSH error fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestKubeconfErr = errors.New("kubeconfig failed")
			},
			wantErrSub: "mint guest operator kubeconfig",
		},
		{
			name: "over-TTL operator cert (>8h) fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				_, kc := makeTestServerCAAndKubeconfig(t, time.Now().UTC(), distro.OperatorCommonName, distro.OperatorGroup, 24*time.Hour)
				fx.guestKubeconfOut = string(kc)
			},
			wantErrSub: "exceeds maximum allowed",
		},
		{
			name: "wrong operator cert group fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				_, kc := makeTestServerCAAndKubeconfig(t, time.Now().UTC(), distro.OperatorCommonName, "system:masters", 4*time.Hour)
				fx.guestKubeconfOut = string(kc)
			},
			wantErrSub: distro.OperatorGroup,
		},
		{
			name: "wrong audit directory mode fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestAuditDirOut = "Access: (0755/drwxr-xr-x)  Uid: (    0/    root)   Gid: (  998/berth-audit)\n"
			},
			wantErrSub: "mode 0755 != expected 2750",
		},
		{
			name: "wrong audit directory group fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestAuditDirOut = "Access: (2750/drwxr-s---)  Uid: (    0/    root)   Gid: (    0/    root)\n"
			},
			wantErrSub: "owned by root:root",
		},
		{
			name: "k3s-config-check SSH error fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestK3sCheckErr = errors.New("k3s-config-check failed")
			},
			wantErrSub: "collect guest k3s-config-check",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			if tc.mutate != nil {
				tc.mutate(t, fx)
			}
			rep, err := fx.verifier().Run(context.Background(), verify.GateVBPerim)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status, rep.Results[0].Error)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}

func TestGateVS10(t *testing.T) {
	addLocalVol := func(t *testing.T, fx *verifyFixture) {
		t.Helper()
		rewriteFixtureSpec(t, fx, func(s *config.ClusterSpec) {
			s.Kubernetes.LocalVolumes = []config.LocalVolumeSpec{
				{Name: "data", SizeGiB: 16},
			}
		})
	}

	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "digest-pinned helperPod and static storage class pass with 0 volumes",
			wantPass: true,
		},
		{
			name: "digest-pinned helperPod and matching static local PV pass",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				addLocalVol(t, fx)
			},
			wantPass: true,
		},
		{
			name: "floating tag helper image fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/api/v1/namespaces/kube-system/configmaps/local-path-config", map[string]any{
					"data": map[string]string{
						"helperPod.yaml": "apiVersion: v1\nkind: Pod\nspec:\n  automountServiceAccountToken: false\n  containers:\n  - name: helper-pod\n    image: busybox:latest\n",
					},
				})
			},
			wantErrSub: "digest-pinned",
		},
		{
			name: "helperPod missing automountServiceAccountToken fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				wantImg, err := distro.EffectiveLocalPathHelperImage(fx.spec)
				require.NoError(t, err)
				fx.k8s.setJSON(t, "/api/v1/namespaces/kube-system/configmaps/local-path-config", map[string]any{
					"data": map[string]string{
						"helperPod.yaml": "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: helper-pod\n    image: " + wantImg + "\n",
					},
				})
			},
			wantErrSub: "automountServiceAccountToken: false",
		},
		{
			name: "helperPod automountServiceAccountToken true fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				wantImg, err := distro.EffectiveLocalPathHelperImage(fx.spec)
				require.NoError(t, err)
				fx.k8s.setJSON(t, "/api/v1/namespaces/kube-system/configmaps/local-path-config", map[string]any{
					"data": map[string]string{
						"helperPod.yaml": "apiVersion: v1\nkind: Pod\nspec:\n  automountServiceAccountToken: true\n  containers:\n  - name: helper-pod\n    image: " + wantImg + "\n",
					},
				})
			},
			wantErrSub: "automountServiceAccountToken: false",
		},
		{
			name: "missing helperPod.yaml key fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/api/v1/namespaces/kube-system/configmaps/local-path-config", map[string]any{
					"data": map[string]string{"config.json": "{}"},
				})
			},
			wantErrSub: "missing helperPod.yaml",
		},
		{
			name: "missing berth-local-static StorageClass fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				delete(fx.k8s.objects, "/apis/storage.k8s.io/v1/storageclasses/"+distro.StaticLocalStorageClassName)
			},
			wantErrSub: "StorageClass/berth-local-static",
		},
		{
			name: "missing static local PersistentVolume fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				addLocalVol(t, fx)
				delete(fx.k8s.objects, "/api/v1/persistentvolumes/berth-vol-data")
			},
			wantErrSub: "PersistentVolume/berth-vol-data",
		},
		{
			name: "wrong static PV reclaimPolicy fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				addLocalVol(t, fx)
				fx.k8s.setJSON(t, "/api/v1/persistentvolumes/berth-vol-data", map[string]any{
					"spec": map[string]any{
						"capacity":                      map[string]string{"storage": "16Gi"},
						"persistentVolumeReclaimPolicy": "Delete",
						"storageClassName":              distro.StaticLocalStorageClassName,
						"local":                         map[string]string{"path": "/var/lib/berth/volumes/data"},
					},
				})
			},
			wantErrSub: "want Retain",
		},
		{
			name: "wrong static PV local path fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				addLocalVol(t, fx)
				fx.k8s.setJSON(t, "/api/v1/persistentvolumes/berth-vol-data", map[string]any{
					"spec": map[string]any{
						"capacity":                      map[string]string{"storage": "16Gi"},
						"persistentVolumeReclaimPolicy": "Retain",
						"storageClassName":              distro.StaticLocalStorageClassName,
						"local":                         map[string]string{"path": "/tmp/wrong"},
					},
				})
			},
			wantErrSub: "local.path=",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			if tc.mutate != nil {
				tc.mutate(t, fx)
			}
			rep, err := fx.verifier().Run(context.Background(), verify.GateVS10)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status, rep.Results[0].Error)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}

func TestGateVBFQDN(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "CoreDNS .10, empty allowed zones, directory mounts, and dns-probe pass",
			wantPass: true,
		},
		{
			name: "CoreDNS with configured allowedUpstreamDNSZones passes",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				rewriteFixtureSpec(t, fx, func(s *config.ClusterSpec) {
					s.Network.AllowedUpstreamDNSZones = []string{"ghcr.io", "storage.googleapis.com"}
				})
			},
			wantPass: true,
		},
		{
			name: "wrong kube-dns clusterIP fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/api/v1/namespaces/kube-system/services/kube-dns", map[string]any{
					"spec": map[string]string{"clusterIP": "10.43.0.53"},
				})
			},
			wantErrSub: "clusterIP=",
		},
		{
			name: "drifted berth-allowed-zones fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/api/v1/namespaces/kube-system/configmaps/"+distro.AllowedZonesConfigMapName, map[string]any{
					"data": map[string]string{"zones.conf": "example.net:53 {\n    forward . 1.1.1.1:53\n}\n"},
				})
			},
			wantErrSub: "allowedUpstreamDNSZones",
		},
		{
			name: "invalid berth-upstream-dns fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/api/v1/namespaces/kube-system/configmaps/"+distro.UpstreamDNSConfigMapName, map[string]any{
					"data": map[string]string{"upstream.conf": "forward . bad-host:53\n"},
				})
			},
			wantErrSub: "invalid upstream target",
		},
		{
			name: "subPath volumeMount on CoreDNS fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				var doc map[string]any
				path := "/apis/apps/v1/namespaces/kube-system/deployments/coredns"
				require.NoError(t, json.Unmarshal(fx.k8s.objects[path], &doc))
				specMap := doc["spec"].(map[string]any)
				tmpl := specMap["template"].(map[string]any)
				podSpec := tmpl["spec"].(map[string]any)
				containers := podSpec["containers"].([]any)
				c0 := containers[0].(map[string]any)
				mounts := c0["volumeMounts"].([]any)
				m0 := mounts[0].(map[string]any)
				m0["subPath"] = "Corefile"
				fx.k8s.setJSON(t, path, doc)
			},
			wantErrSub: "must not use subPath",
		},
		{
			name: "mismatched upstream-dns-sha256 annotation fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				var doc map[string]any
				path := "/apis/apps/v1/namespaces/kube-system/deployments/coredns"
				require.NoError(t, json.Unmarshal(fx.k8s.objects[path], &doc))
				specMap := doc["spec"].(map[string]any)
				tmpl := specMap["template"].(map[string]any)
				meta := tmpl["metadata"].(map[string]any)
				anns := meta["annotations"].(map[string]any)
				anns[distro.UpstreamDNSAnnotationKey] = strings.Repeat("0", 64)
				fx.k8s.setJSON(t, path, doc)
			},
			wantErrSub: distro.UpstreamDNSAnnotationKey,
		},
		{
			name: "guest dns-probe failure fails gate",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestDNSProbeErr = errors.New("dig failed")
			},
			wantErrSub: "guest dns-probe failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			if tc.mutate != nil {
				tc.mutate(t, fx)
			}
			rep, err := fx.verifier().Run(context.Background(), verify.GateVBFQDN)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status, rep.Results[0].Error)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}

func TestGateVBAtRest(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "secretbox encryption, valid audit policy, and 0640 audit.log pass",
			wantPass: true,
		},
		{
			name: "secrets-encryption disabled fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestK3sCfgOut = strings.Replace(fx.guestK3sCfgOut, "secrets-encryption: true", "secrets-encryption: false", 1)
			},
			wantErrSub: "secrets-encryption: true",
		},
		{
			name: "wrong secrets-encryption-provider fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestK3sCfgOut = strings.Replace(fx.guestK3sCfgOut, "secretbox", "aescbc", 1)
			},
			wantErrSub: "want secretbox",
		},
		{
			name: "duplicate admission-control-config-file arg fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestK3sCfgOut = strings.Replace(
					fx.guestK3sCfgOut,
					"  - admission-control-config-file=/etc/rancher/k3s/psa-config.yaml",
					"  - admission-control-config-file=/etc/rancher/k3s/psa-config.yaml\n  - admission-control-config-file=/etc/rancher/k3s/psa-config.yaml",
					1,
				)
			},
			wantErrSub: "exactly 1 admission-control-config-file",
		},
		{
			name: "audit policy with RequestResponse body capture fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestAuditPolOut = strings.Replace(fx.guestAuditPolOut, "level: Metadata", "level: RequestResponse", 1)
			},
			wantErrSub: "body logging prohibited",
		},
		{
			name: "audit.log mode 0644 fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestAuditLogOut = "Access: (0644/-rw-r--r--)  Uid: (    0/    root)   Gid: (  998/berth-audit)\n"
			},
			wantErrSub: "mode 0644 != expected 0640",
		},
		{
			name: "state.db missing secretbox header fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSecretboxOut = "secretbox_header_present=no\n"
			},
			wantErrSub: "secretbox_header_present=no",
		},
		{
			name: "state.db missing fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSecretboxOut = "state_db=missing\n"
			},
			wantErrSub: "state_db=missing",
		},
		{
			name: "empty state-db-secretbox section fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestSecretboxOut = ""
			},
			wantErrSub: "missing state-db-secretbox",
		},
		{
			name: "k3s-config-check SSH error fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestK3sCheckErr = errors.New("permission denied")
			},
			wantErrSub: "collect guest k3s-config-check",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			if tc.mutate != nil {
				tc.mutate(t, fx)
			}
			rep, err := fx.verifier().Run(context.Background(), verify.GateVBAtRest)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status, rep.Results[0].Error)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}

func TestGateVBAdm(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture)
		wantPass   bool
		wantErrSub string
	}{
		{
			name:     "restricted PSA config, both inline-CEL VAP pairs, and namespace labels pass",
			wantPass: true,
		},
		{
			name: "custom NamespacePSA entries pass when labels match",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				rewriteFixtureSpec(t, fx, func(s *config.ClusterSpec) {
					s.Security.NamespacePSA = []config.NamespacePSASpec{
						{Name: "apps", Enforce: config.PSALevelRestricted},
						{Name: "sandbox", Enforce: config.PSALevelBaseline},
					}
				})
			},
			wantPass: true,
		},
		{
			name: "psa-config.yaml with namespace exemption fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestPSACfgOut = strings.Replace(fx.guestPSACfgOut, "namespaces: []", "namespaces: [kube-system]", 1)
			},
			wantErrSub: "zero exemptions",
		},
		{
			name: "psa-config.yaml with non-restricted default fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestPSACfgOut = strings.Replace(fx.guestPSACfgOut, "enforce: restricted", "enforce: baseline", 1)
			},
			wantErrSub: "restricted/restricted/restricted",
		},
		{
			name: "k3s-config-check SSH error fails",
			mutate: func(_ *testing.T, fx *verifyFixture) {
				fx.guestK3sCheckErr = errors.New("permission denied")
			},
			wantErrSub: "collect guest k3s-config-check",
		},
		{
			name: "VAP with failurePolicy Ignore fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/"+security.ServiceExposurePolicyName, map[string]any{
					"spec": map[string]any{
						"failurePolicy": "Ignore",
						"validations":   []map[string]string{{"expression": "true"}},
					},
				})
			},
			wantErrSub: "want Fail",
		},
		{
			name: "VAP with paramKind ConfigMap indirection fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/"+security.PolicyLockPolicyName, map[string]any{
					"spec": map[string]any{
						"failurePolicy": "Fail",
						"paramKind":     map[string]string{"apiVersion": "v1", "kind": "ConfigMap"},
						"validations":   []map[string]string{{"expression": "true"}},
					},
				})
			},
			wantErrSub: "no paramKind",
		},
		{
			name: "VAPBinding with Warn instead of Deny fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/"+security.PolicyLockPolicyName, map[string]any{
					"spec": map[string]any{
						"policyName":        security.PolicyLockPolicyName,
						"validationActions": []string{"Warn"},
					},
				})
			},
			wantErrSub: "want [Deny]",
		},
		{
			name: "missing berth-system PSA label fails",
			mutate: func(t *testing.T, fx *verifyFixture) {
				t.Helper()
				fx.k8s.setJSON(t, "/api/v1/namespaces/berth-system", map[string]any{
					"metadata": map[string]any{"labels": map[string]string{}},
				})
			},
			wantErrSub: "namespace/berth-system",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			if tc.mutate != nil {
				tc.mutate(t, fx)
			}
			rep, err := fx.verifier().Run(context.Background(), verify.GateVBAdm)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			if tc.wantPass {
				assert.Equal(t, verify.StatusPass, rep.Results[0].Status, rep.Results[0].Error)
				return
			}
			assert.Equal(t, verify.StatusFail, rep.Results[0].Status)
			assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
		})
	}
}

func TestGateVBPKI(t *testing.T) {
	now := time.Now().UTC()
	addTLSExposedSvc := func(t *testing.T, fx *verifyFixture) {
		t.Helper()
		rewriteFixtureSpec(t, fx, func(s *config.ClusterSpec) {
			//nolint:gosec // synthetic Kubernetes Secret name for test fixture, not a credential
			s.Network.ExposedServices = []config.ExposedServiceSpec{{
				Name:                  "edge-api",
				VIP:                   "10.99.1.10",
				Ports:                 []config.ServicePortSpec{{Port: 443, TargetPort: "8443", Protocol: "TCP"}},
				Selector:              map[string]string{"app": "edge-api"},
				BackendNamespace:      "apps",
				BackendServiceAccount: "edge-api-sa",
				DNSName:               "edge-api.cluster.internal",
				AllowedPeerCIDRs:      []string{"10.99.0.10/32"},
				TLSSecretRef:          "edge-api-tls",
			}}
		})
	}

	tests := []struct {
		name       string
		mutate     func(t *testing.T, fx *verifyFixture, v *verify.Verifier)
		wantStatus verify.CheckStatus
		wantErrSub string
	}{
		{
			name:       "valid Edge Root CA with zero TLS exposed services passes",
			wantStatus: verify.StatusPass,
		},
		{
			name: "missing Edge Root CA with zero TLS exposed services skips cleanly",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				require.NoError(t, os.Remove(filepath.Join(fx.vmPaths.StateDir, "pki", pki.CACertFilename)))
			},
			wantStatus: verify.StatusSkip,
		},
		{
			name: "missing Edge Root CA when exposed service requires TLS fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				addTLSExposedSvc(t, fx)
				require.NoError(t, os.Remove(filepath.Join(fx.vmPaths.StateDir, "pki", pki.CACertFilename)))
			},
			wantStatus: verify.StatusFail,
			wantErrSub: "read edge Root CA",
		},
		{
			name: "valid Edge Root CA with both live Kubernetes TLS Secret and disk leaf passes",
			mutate: func(t *testing.T, fx *verifyFixture, v *verify.Verifier) {
				t.Helper()
				addTLSExposedSvc(t, fx)
				customDir := filepath.Join(t.TempDir(), "edge-pki")
				ca, err := pki.InitRootCA(fx.spec, now)
				require.NoError(t, err)
				require.NoError(t, pki.SaveRootCA(customDir, ca))
				leaf, err := pki.IssueServerLeaf(fx.spec, ca, "edge-api.cluster.internal", pki.DefaultLeafValidity, now)
				require.NoError(t, err)
				require.NoError(t, pki.SaveLeaf(customDir, "edge-api", leaf))
				fx.k8s.setJSON(t, "/api/v1/namespaces/apps/secrets/edge-api-tls", map[string]any{
					"type": "kubernetes.io/tls",
					"data": map[string]string{
						"tls.crt": base64.StdEncoding.EncodeToString(leaf.CertPEM),
					},
				})
				v.PKIDir = customDir
				v.K8sClient = fx.k8s
				v.Now = func() time.Time { return now.Add(time.Hour) }
			},
			wantStatus: verify.StatusPass,
		},
		{
			name: "valid Edge Root CA with live Kubernetes TLS Secret and absent disk leaf passes",
			mutate: func(t *testing.T, fx *verifyFixture, v *verify.Verifier) {
				t.Helper()
				addTLSExposedSvc(t, fx)
				customDir := filepath.Join(t.TempDir(), "edge-pki-k8s")
				ca, err := pki.InitRootCA(fx.spec, now)
				require.NoError(t, err)
				require.NoError(t, pki.SaveRootCA(customDir, ca))
				leaf, err := pki.IssueServerLeaf(fx.spec, ca, "edge-api.cluster.internal", pki.DefaultLeafValidity, now)
				require.NoError(t, err)
				fx.k8s.setJSON(t, "/api/v1/namespaces/apps/secrets/edge-api-tls", map[string]any{
					"type": "kubernetes.io/tls",
					"data": map[string]string{
						"tls.crt": base64.StdEncoding.EncodeToString(leaf.CertPEM),
					},
				})
				v.PKIDir = customDir
				v.K8sClient = fx.k8s
				v.Now = func() time.Time { return now.Add(time.Hour) }
			},
			wantStatus: verify.StatusPass,
		},
		{
			name: "valid disk leaf does not bypass missing live Kubernetes TLS Secret",
			mutate: func(t *testing.T, fx *verifyFixture, v *verify.Verifier) {
				t.Helper()
				addTLSExposedSvc(t, fx)
				customDir := filepath.Join(t.TempDir(), "edge-pki-missing-secret")
				ca, err := pki.InitRootCA(fx.spec, now)
				require.NoError(t, err)
				require.NoError(t, pki.SaveRootCA(customDir, ca))
				leaf, err := pki.IssueServerLeaf(fx.spec, ca, "edge-api.cluster.internal", pki.DefaultLeafValidity, now)
				require.NoError(t, err)
				require.NoError(t, pki.SaveLeaf(customDir, "edge-api", leaf))
				v.PKIDir = customDir
				v.K8sClient = fx.k8s
				v.Now = func() time.Time { return now.Add(time.Hour) }
			},
			wantStatus: verify.StatusFail,
			wantErrSub: "get TLS Secret apps/edge-api-tls",
		},
		{
			name: "valid disk leaf does not bypass wrong-DNS live Kubernetes TLS Secret",
			mutate: func(t *testing.T, fx *verifyFixture, v *verify.Verifier) {
				t.Helper()
				addTLSExposedSvc(t, fx)
				customDir := filepath.Join(t.TempDir(), "edge-pki-wrong-live-dns")
				ca, err := pki.InitRootCA(fx.spec, now)
				require.NoError(t, err)
				require.NoError(t, pki.SaveRootCA(customDir, ca))
				goodLeaf, err := pki.IssueServerLeaf(fx.spec, ca, "edge-api.cluster.internal", pki.DefaultLeafValidity, now)
				require.NoError(t, err)
				require.NoError(t, pki.SaveLeaf(customDir, "edge-api", goodLeaf))
				badLeaf, err := pki.IssueServerLeaf(fx.spec, ca, "other.cluster.internal", pki.DefaultLeafValidity, now)
				require.NoError(t, err)
				fx.k8s.setJSON(t, "/api/v1/namespaces/apps/secrets/edge-api-tls", map[string]any{
					"type": "kubernetes.io/tls",
					"data": map[string]string{
						"tls.crt": base64.StdEncoding.EncodeToString(badLeaf.CertPEM),
					},
				})
				v.PKIDir = customDir
				v.K8sClient = fx.k8s
				v.Now = func() time.Time { return now.Add(time.Hour) }
			},
			wantStatus: verify.StatusFail,
			wantErrSub: "verify live TLS Secret leaf cert for edge-api",
		},
		{
			name: "valid live TLS Secret with wrong-DNS disk leaf fails",
			mutate: func(t *testing.T, fx *verifyFixture, v *verify.Verifier) {
				t.Helper()
				addTLSExposedSvc(t, fx)
				customDir := filepath.Join(t.TempDir(), "edge-pki-wrong-disk-dns")
				ca, err := pki.InitRootCA(fx.spec, now)
				require.NoError(t, err)
				require.NoError(t, pki.SaveRootCA(customDir, ca))
				goodLeaf, err := pki.IssueServerLeaf(fx.spec, ca, "edge-api.cluster.internal", pki.DefaultLeafValidity, now)
				require.NoError(t, err)
				fx.k8s.setJSON(t, "/api/v1/namespaces/apps/secrets/edge-api-tls", map[string]any{
					"type": "kubernetes.io/tls",
					"data": map[string]string{
						"tls.crt": base64.StdEncoding.EncodeToString(goodLeaf.CertPEM),
					},
				})
				badLeaf, err := pki.IssueServerLeaf(fx.spec, ca, "other.cluster.internal", pki.DefaultLeafValidity, now)
				require.NoError(t, err)
				require.NoError(t, pki.SaveLeaf(customDir, "edge-api", badLeaf))
				v.PKIDir = customDir
				v.K8sClient = fx.k8s
				v.Now = func() time.Time { return now.Add(time.Hour) }
			},
			wantStatus: verify.StatusFail,
			wantErrSub: "verify disk leaf cert",
		},
		{
			name: "Kubernetes Secret with wrong type fails",
			mutate: func(t *testing.T, fx *verifyFixture, v *verify.Verifier) {
				t.Helper()
				addTLSExposedSvc(t, fx)
				customDir := filepath.Join(t.TempDir(), "edge-pki-bad-secret")
				ca, err := pki.InitRootCA(fx.spec, now)
				require.NoError(t, err)
				require.NoError(t, pki.SaveRootCA(customDir, ca))
				fx.k8s.setJSON(t, "/api/v1/namespaces/apps/secrets/edge-api-tls", map[string]any{
					"type": "Opaque",
					"data": map[string]string{"tls.crt": "dGVzdA=="},
				})
				v.PKIDir = customDir
				v.K8sClient = fx.k8s
				v.Now = func() time.Time { return now.Add(time.Hour) }
			},
			wantStatus: verify.StatusFail,
			wantErrSub: "want kubernetes.io/tls",
		},
		{
			name: "corrupt Edge Root CA fails",
			mutate: func(t *testing.T, fx *verifyFixture, _ *verify.Verifier) {
				t.Helper()
				writeFileWithMode(t, filepath.Join(fx.vmPaths.StateDir, "pki", pki.CACertFilename), []byte("corrupt\n"), 0o644)
			},
			wantStatus: verify.StatusFail,
			wantErrSub: "verify edge Root CA",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPassingFixture(t)
			v := fx.verifier()
			if tc.mutate != nil {
				tc.mutate(t, fx, v)
			}
			rep, err := v.Run(context.Background(), verify.GateVBPKI)
			require.NoError(t, err)
			require.Len(t, rep.Results, 1)
			assert.Equal(t, tc.wantStatus, rep.Results[0].Status, rep.Results[0].Error)
			if tc.wantErrSub != "" {
				assert.Contains(t, rep.Results[0].Error, tc.wantErrSub)
			}
		})
	}
}
