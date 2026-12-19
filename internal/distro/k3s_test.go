package distro

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/config"
)

func testClusterSpec(t *testing.T) *config.ClusterSpec {
	t.Helper()
	spec := config.DefaultSpec()
	require.NoError(t, spec.Validate())
	return &spec
}

func TestRenderK3sConfig(t *testing.T) {
	t.Parallel()

	t.Run("default and custom specs render complete CIS SQLite config", func(t *testing.T) {
		t.Parallel()
		customSpec := config.DefaultSpec()
		customSpec.Metadata.Name = "lab"
		customSpec.Network.VPNCIDR = "10.98.0.0/24"
		customSpec.Network.VIPPoolCIDR = "10.98.1.0/24"
		customSpec.PKI.PermittedIPRanges = []string{"10.98.1.0/24"}
		customSpec.PKI.PrivateDomain = "lab.internal"
		customSpec.Kubernetes.PodCIDR = "10.44.0.0/16"
		customSpec.Kubernetes.ServiceCIDR = "10.45.0.0/16"
		require.NoError(t, customSpec.Validate())

		tests := []struct {
			name        string
			spec        *config.ClusterSpec
			wantGuestIP string
			wantDNSIP   string
			wantPodCIDR string
			wantSvcCIDR string
			wantAPIFQDN string
		}{
			{
				name:        "default spec",
				spec:        testClusterSpec(t),
				wantGuestIP: "10.99.0.1",
				wantDNSIP:   "10.43.0.10",
				wantPodCIDR: "10.42.0.0/16",
				wantSvcCIDR: "10.43.0.0/16",
				wantAPIFQDN: "api.cluster.internal",
			},
			{
				name:        "custom disposable spec",
				spec:        &customSpec,
				wantGuestIP: "10.98.0.1",
				wantDNSIP:   "10.45.0.10",
				wantPodCIDR: "10.44.0.0/16",
				wantSvcCIDR: "10.45.0.0/16",
				wantAPIFQDN: "api.lab.internal",
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				rendered, err := RenderK3sConfig(tc.spec)
				require.NoError(t, err)

				var raw map[string]any
				require.NoError(t, yaml.Unmarshal([]byte(rendered), &raw))
				assert.NotContains(t, raw, "profile", "RKE2 profile: cis must not be used on k3s")

				var doc k3sConfigDoc
				require.NoError(t, yaml.Unmarshal([]byte(rendered), &doc))
				assert.Equal(t, "0600", doc.WriteKubeconfigMode)
				assert.Equal(t, tc.wantGuestIP, doc.BindAddress)
				assert.Equal(t, tc.wantGuestIP, doc.AdvertiseAddress)
				assert.Equal(t, tc.wantGuestIP, doc.NodeIP)
				assert.Equal(t, tc.wantPodCIDR, doc.ClusterCIDR)
				assert.Equal(t, tc.wantSvcCIDR, doc.ServiceCIDR)
				assert.Equal(t, tc.wantDNSIP, doc.ClusterDNS)
				assert.Equal(t, []string{tc.wantGuestIP, tc.wantAPIFQDN}, doc.TLSSAN)
				assert.Equal(t, "none", doc.FlannelBackend)
				assert.True(t, doc.DisableNetworkPolicy)
				assert.True(t, doc.DisableKubeProxy)
				assert.True(t, doc.DisableHelmController)
				assert.Equal(t, []string{"traefik", "servicelb", "metrics-server", "coredns", "local-storage"}, doc.Disable)
				assert.True(t, doc.ProtectKernelDefaults)
				assert.True(t, doc.SecretsEncryption)
				assert.Equal(t, "secretbox", doc.SecretsEncryptionProvider)

				assert.Equal(t, []string{
					"anonymous-auth=false",
					"profiling=false",
					"authorization-mode=Node,RBAC",
					"enable-admission-plugins=NodeRestriction",
					"admission-control-config-file=/etc/rancher/k3s/psa-config.yaml",
					"audit-policy-file=/etc/rancher/k3s/audit-policy.yaml",
					"audit-log-path=/var/log/kubernetes/audit.log",
					"audit-log-maxage=14",
					"audit-log-maxbackup=10",
					"audit-log-maxsize=20",
				}, doc.KubeAPIServerArg)
				assert.Equal(t, []string{"use-service-account-credentials=true"}, doc.KubeControllerManagerArg)
				assert.Equal(t, []string{
					"system-reserved=memory=1000Mi,cpu=500m",
					"kube-reserved=memory=512Mi,cpu=500m",
					"eviction-hard=memory.available<750Mi,nodefs.available<15%,nodefs.inodesFree<5%,imagefs.available<15%,imagefs.inodesFree<5%",
					"image-gc-high-threshold=55",
					"image-gc-low-threshold=45",
					"container-log-max-size=10Mi",
					"container-log-max-files=2",
					"pod-max-pids=4096",
				}, doc.KubeletArg)
			})
		}
	})

	t.Run("rejects nil and invalid specs", func(t *testing.T) {
		t.Parallel()
		badSpec := config.DefaultSpec()
		badSpec.Network.VPNCIDR = "not-a-cidr"

		tests := []struct {
			name string
			spec *config.ClusterSpec
		}{
			{name: "nil spec", spec: nil},
			{name: "invalid spec", spec: &badSpec},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := RenderK3sConfig(tc.spec)
				require.Error(t, err)
			})
		}
	})
}

func TestRenderK3sAuditDropIn(t *testing.T) {
	t.Parallel()

	dropIn := RenderK3sAuditDropIn()
	assert.Contains(t, dropIn, "[Service]\n")
	assert.Contains(t, dropIn, "getent group berth-audit >/dev/null || /usr/sbin/groupadd --system berth-audit")
	assert.Contains(t, dropIn, "/usr/bin/install -d -m 2750 -o root -g berth-audit /var/log/kubernetes")
	assert.Contains(t, dropIn, "umask 027; touch /var/log/kubernetes/audit.log; chown root:berth-audit /var/log/kubernetes/audit.log; chmod 0640 /var/log/kubernetes/audit.log")
}

func TestRenderAuditPolicy(t *testing.T) {
	t.Parallel()

	raw, err := RenderAuditPolicy()
	require.NoError(t, err)
	require.NoError(t, ValidateAuditPolicy(raw))

	assert.NotContains(t, raw, "RequestResponse")
	assert.NotContains(t, raw, "level: Request")
	assert.NotContains(t, raw, `group: "*"`)
	assert.NotContains(t, raw, "group: '*'")

	var doc auditPolicyDoc
	require.NoError(t, yaml.Unmarshal([]byte(raw), &doc))
	assert.Equal(t, "audit.k8s.io/v1", doc.APIVersion)
	assert.Equal(t, "Policy", doc.Kind)
	assert.Equal(t, []string{"RequestReceived"}, doc.OmitStages)
	require.Len(t, doc.Rules, 8)

	// Rule 1a: nonResourceURLs ONLY.
	assert.Equal(t, "None", doc.Rules[0].Level)
	assert.Equal(t, []string{"/healthz*", "/livez*", "/readyz*", "/version", "/metrics"}, doc.Rules[0].NonResourceURLs)
	assert.Empty(t, doc.Rules[0].Resources)
	assert.Empty(t, doc.Rules[0].Namespaces)

	// Rule 1b: leases, events, and */status across explicit API groups (never group: "*").
	assert.Equal(t, "None", doc.Rules[1].Level)
	assert.Empty(t, doc.Rules[1].NonResourceURLs)
	assert.Equal(t, []auditGroupResources{
		{Group: "coordination.k8s.io", Resources: []string{"leases", "*/status"}},
		{Group: "", Resources: []string{"events", "*/status"}},
		{Group: "events.k8s.io", Resources: []string{"events"}},
		{Group: "apps", Resources: []string{"*/status"}},
		{Group: "batch", Resources: []string{"*/status"}},
		{Group: "networking.k8s.io", Resources: []string{"*/status"}},
		{Group: "cilium.io", Resources: []string{"*/status"}},
		{Group: "gateway.networking.k8s.io", Resources: []string{"*/status"}},
		{Group: "discovery.k8s.io", Resources: []string{"*/status"}},
		{Group: "policy", Resources: []string{"*/status"}},
		{Group: "autoscaling", Resources: []string{"*/status"}},
	}, doc.Rules[1].Resources)

	// Rule 1c: endpointslice-controller endpointslices.
	assert.Equal(t, "None", doc.Rules[2].Level)
	assert.Equal(t, []string{"system:serviceaccount:kube-system:endpointslice-controller"}, doc.Rules[2].Users)
	assert.Equal(t, []auditGroupResources{
		{Group: "discovery.k8s.io", Resources: []string{"endpointslices"}},
	}, doc.Rules[2].Resources)

	// Rule 2: ALL verbs on sensitive resources.
	assert.Equal(t, "Metadata", doc.Rules[3].Level)
	assert.Empty(t, doc.Rules[3].Verbs)
	require.Len(t, doc.Rules[3].Resources, 4)
	assert.Equal(t, []string{"secrets", "serviceaccounts/token"}, doc.Rules[3].Resources[0].Resources)
	assert.Equal(t, "authentication.k8s.io", doc.Rules[3].Resources[1].Group)
	assert.Equal(t, []string{"tokenreviews"}, doc.Rules[3].Resources[1].Resources)
	assert.Equal(t, "rbac.authorization.k8s.io", doc.Rules[3].Resources[2].Group)
	assert.Equal(t, "admissionregistration.k8s.io", doc.Rules[3].Resources[3].Group)
	assert.Contains(t, doc.Rules[3].Resources[3].Resources, "validatingadmissionpolicies")
	assert.Contains(t, doc.Rules[3].Resources[3].Resources, "validatingadmissionpolicybindings")

	// Rule 3: remaining mutations.
	assert.Equal(t, "Metadata", doc.Rules[4].Level)
	assert.Equal(t, []string{"create", "update", "patch", "delete", "deletecollection"}, doc.Rules[4].Verbs)

	// Rule 4a: controller-manager & scheduler reads.
	assert.Equal(t, "None", doc.Rules[5].Level)
	assert.Equal(t, []string{"get", "list", "watch"}, doc.Rules[5].Verbs)
	assert.Equal(t, []string{"system:kube-controller-manager", "system:kube-scheduler"}, doc.Rules[5].Users)

	// Rule 4b: nodes & kube-system SA reads.
	assert.Equal(t, "None", doc.Rules[6].Level)
	assert.Equal(t, []string{"get", "list", "watch"}, doc.Rules[6].Verbs)
	assert.Equal(t, []string{"system:nodes", "system:serviceaccounts:kube-system"}, doc.Rules[6].UserGroups)

	// Rule 5: catch-all Metadata.
	assert.Equal(t, "Metadata", doc.Rules[7].Level)
	assert.True(t, isCatchAllAuditRule(doc.Rules[7]))
}

func TestValidateAuditPolicyNegative(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{name: "empty", raw: "   ", wantErr: "must not be empty"},
		{name: "invalid yaml", raw: ":\t:", wantErr: "decode audit policy"},
		{name: "multi document", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: Metadata\n---\napiVersion: v1\n", wantErr: "exactly one YAML document"},
		{name: "unknown field", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nextra: true\nrules:\n- level: Metadata\n", wantErr: "decode audit policy"},
		{name: "wrong apiVersion", raw: "apiVersion: audit.k8s.io/v1beta1\nkind: Policy\nrules:\n- level: Metadata\n", wantErr: "apiVersion"},
		{name: "wrong kind", raw: "apiVersion: audit.k8s.io/v1\nkind: Config\nrules:\n- level: Metadata\n", wantErr: "kind"},
		{name: "bad omitStages", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nomitStages: [Bogus]\nrules:\n- level: Metadata\n", wantErr: "unsupported audit stage"},
		{name: "empty rules", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules: []\n", wantErr: "at least one rule"},
		{name: "request body level prohibited", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: Request\n- level: Metadata\n", wantErr: "body logging prohibited"},
		{name: "requestResponse prohibited", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: RequestResponse\n- level: Metadata\n", wantErr: "body logging prohibited"},
		{name: "rule bad omitStages", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n  omitStages: [Nope]\n- level: Metadata\n", wantErr: "unsupported audit stage"},
		{name: "combined nonResourceURLs and resources", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n  nonResourceURLs: [/healthz*]\n  resources:\n  - group: \"\"\n    resources: [events]\n- level: Metadata\n", wantErr: "cannot be combined"},
		{name: "nonResourceURL missing slash", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n  nonResourceURLs: [healthz]\n- level: Metadata\n", wantErr: "must start with '/'"},
		{name: "nonResourceURL mid wildcard", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n  nonResourceURLs: [/api/*/healthz]\n- level: Metadata\n", wantErr: "only permitted at the end"},
		{name: "leading slash status resource", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n  resources:\n  - group: \"\"\n    resources: [/status]\n- level: Metadata\n", wantErr: "must not begin or end with '/'"},
		{name: "wildcard API group rejected", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n  resources:\n  - group: \"*\"\n    resources: [\"*/status\"]\n- level: Metadata\n", wantErr: "invalid API group"},
		{name: "empty resource entry", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n  resources:\n  - group: \"\"\n    resources: [\"\"]\n- level: Metadata\n", wantErr: "must not be empty"},
		{name: "two slashes in resource", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n  resources:\n  - group: \"\"\n    resources: [pods/status/extra]\n- level: Metadata\n", wantErr: "at most one '/'"},
		{name: "invalid base resource", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n  resources:\n  - group: \"\"\n    resources: [BAD_RES]\n- level: Metadata\n", wantErr: "invalid resource name"},
		{name: "invalid subresource", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n  resources:\n  - group: \"\"\n    resources: [pods/BAD_SUB]\n- level: Metadata\n", wantErr: "invalid subresource"},
		{name: "invalid API group", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n  resources:\n  - group: INVALID_GROUP\n    resources: [\"*\"]\n- level: Metadata\n", wantErr: "invalid API group"},
		{name: "resourceNames without resources", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n  resources:\n  - group: \"\"\n    resourceNames: [foo]\n- level: Metadata\n", wantErr: "requires non-empty resources"},
		{name: "final rule not catch-all", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n", wantErr: "Metadata catch-all"},
		{name: "final rule filtered", raw: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: Metadata\n  verbs: [create]\n", wantErr: "Metadata catch-all"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateAuditPolicy(tc.raw)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}
