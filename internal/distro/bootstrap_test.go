package distro

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/transport"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

type fakeGuestSSH struct {
	events           *[]string
	sshReadyFailures int
	bootstrapOut     []byte
	bootstrapErr     error
	kubeconfigOut    []byte
	kubeconfigErr    error
	streamedK3sBytes []byte
}

func (f *fakeGuestSSH) Run(_ context.Context, stdin io.Reader, remoteArgs ...string) (transport.CmdResult, error) {
	cmdKey := strings.Join(remoteArgs, " ")
	if cmdKey == "true" {
		*f.events = append(*f.events, "ssh:true")
		if f.sshReadyFailures > 0 {
			f.sshReadyFailures--
			return transport.CmdResult{}, errors.New("connection refused")
		}
		return transport.CmdResult{}, nil
	}
	if strings.HasSuffix(cmdKey, BootstrapScriptPath) {
		*f.events = append(*f.events, "ssh:berth-bootstrap-k3s")
		if stdin != nil {
			b, err := io.ReadAll(stdin)
			if err != nil {
				return transport.CmdResult{}, err
			}
			f.streamedK3sBytes = b
		}
		if f.bootstrapErr != nil {
			return transport.CmdResult{}, f.bootstrapErr
		}
		return transport.CmdResult{Stdout: f.bootstrapOut}, nil
	}
	if strings.HasSuffix(cmdKey, KubeconfigScriptPath) {
		*f.events = append(*f.events, "ssh:berth-kubeconfig")
		if f.kubeconfigErr != nil {
			return transport.CmdResult{}, f.kubeconfigErr
		}
		return transport.CmdResult{Stdout: f.kubeconfigOut}, nil
	}
	return transport.CmdResult{}, errors.New("unexpected remote SSH command: " + cmdKey)
}

type fakeGuestOps struct {
	events       *[]string
	maintOpenErr error
	maintCloseFn func(ctx context.Context) error
	prePullErr   error
	prePulledRef string
	closeCount   int
}

func (f *fakeGuestOps) MaintOpen(_ context.Context, mode string, ttlSeconds int) error {
	*f.events = append(*f.events, "ops:maint-open:"+mode)
	_ = ttlSeconds
	return f.maintOpenErr
}

func (f *fakeGuestOps) MaintClose(ctx context.Context) error {
	f.closeCount++
	*f.events = append(*f.events, "ops:maint-close")
	if f.maintCloseFn != nil {
		return f.maintCloseFn(ctx)
	}
	return nil
}

func (f *fakeGuestOps) ImagePrePull(_ context.Context, digestRef string) error {
	f.prePulledRef = digestRef
	*f.events = append(*f.events, "ops:image-pre-pull")
	return f.prePullErr
}

type fakeK8sApplier struct {
	events          *[]string
	readyzErr       error
	patchErr        error
	kubeSystemJSON  []byte
	getErr          error
	ciliumV2Handler func(call int) ([]byte, error)
	ciliumV2Calls   int
	applyErrAt      string
	waitDSErr       error
	waitDeployErr   error
	waitDeployErrAt string
	appliedDocs     []string
}

func (f *fakeK8sApplier) Readyz(_ context.Context) error {
	*f.events = append(*f.events, "k8s:readyz")
	return f.readyzErr
}

func (f *fakeK8sApplier) ApplyManifest(_ context.Context, yamlDoc []byte) error {
	raw := string(yamlDoc)
	tag := classifyAppliedManifest(raw)
	*f.events = append(*f.events, "k8s:apply:"+tag)
	f.appliedDocs = append(f.appliedDocs, raw)
	if f.applyErrAt != "" && f.applyErrAt == tag {
		return errors.New("apply failed at " + tag)
	}
	return nil
}

func classifyAppliedManifest(raw string) string {
	switch {
	case strings.Contains(raw, "cilium-marker"):
		return "cilium"
	case strings.Contains(raw, "name: kube-dns"):
		return "coredns"
	case strings.Contains(raw, "name: "+StaticLocalStorageClassName):
		return "static-pvs"
	case strings.Contains(raw, "name: local-path-provisioner"):
		return "local-path"
	case strings.Contains(raw, "name: berth-system"):
		return "namespaces"
	case strings.Contains(raw, "policies-marker"):
		return "policies"
	case strings.Contains(raw, "admission-marker"):
		return "admission"
	default:
		return "unknown"
	}
}

func (f *fakeK8sApplier) GetObject(_ context.Context, apiPath string) ([]byte, error) {
	*f.events = append(*f.events, "k8s:get:"+apiPath)
	if apiPath == ciliumV2APIPath {
		f.ciliumV2Calls++
		if f.ciliumV2Handler != nil {
			return f.ciliumV2Handler(f.ciliumV2Calls)
		}
		return []byte(`{"resources":[{"name":"ciliumloadbalancerippools"},{"name":"ciliumclusterwidenetworkpolicies"},{"name":"ciliumnetworkpolicies"}]}`), nil
	}
	if f.getErr != nil {
		return nil, f.getErr
	}
	return f.kubeSystemJSON, nil
}

func (f *fakeK8sApplier) PatchJSONMerge(_ context.Context, apiPath string, _ []byte) error {
	*f.events = append(*f.events, "k8s:patch:"+apiPath)
	return f.patchErr
}

func (f *fakeK8sApplier) PatchConfigMapData(_ context.Context, _, _ string, _ map[string]string) error {
	return nil
}

func (f *fakeK8sApplier) PatchDeploymentPodAnnotation(_ context.Context, _, _, _, _ string) error {
	return nil
}

func (f *fakeK8sApplier) WaitDeploymentReady(_ context.Context, ns, name string, _ time.Duration) error {
	*f.events = append(*f.events, "k8s:wait-deploy:"+ns+"/"+name)
	if f.waitDeployErrAt != "" && f.waitDeployErrAt == ns+"/"+name {
		return f.waitDeployErr
	}
	if f.waitDeployErrAt == "" && f.waitDeployErr != nil {
		return f.waitDeployErr
	}
	return nil
}

func (f *fakeK8sApplier) WaitDaemonSetReady(_ context.Context, ns, name string, _ time.Duration) error {
	*f.events = append(*f.events, "k8s:wait-ds:"+ns+"/"+name)
	return f.waitDSErr
}

type fakeManifestProvider struct {
	ciliumYAML    []byte
	ciliumErr     error
	policiesYAML  []byte
	policiesErr   error
	admissionYAML []byte
	admissionErr  error
	ciliumCalled  bool
}

func (f *fakeManifestProvider) RenderCilium(_ context.Context, _ *config.ClusterSpec) ([]byte, error) {
	f.ciliumCalled = true
	return f.ciliumYAML, f.ciliumErr
}

func (f *fakeManifestProvider) RenderPolicies(_ context.Context, _ *config.ClusterSpec, _ transport.LeaseTuple) ([]byte, error) {
	return f.policiesYAML, f.policiesErr
}

func (f *fakeManifestProvider) RenderAdmission(_ context.Context, _ *config.ClusterSpec) ([]byte, error) {
	return f.admissionYAML, f.admissionErr
}

func newTestPhaseBHarness(t *testing.T) (*config.ClusterSpec, PhaseBOptions, PhaseBDeps, *[]string, *fakeGuestSSH, *fakeGuestOps, *fakeK8sApplier, *fakeManifestProvider) {
	t.Helper()
	pki := newTestPKI(t)
	tmpDir := t.TempDir()
	k3sBytes := []byte("synthetic-k3s-arm64-binary-payload")
	sum := sha256.Sum256(k3sBytes)
	k3sSHA := hex.EncodeToString(sum[:])
	k3sPath := filepath.Join(tmpDir, "k3s-arm64")
	require.NoError(t, os.WriteFile(k3sPath, k3sBytes, 0o600))

	spec := testClusterSpec(t)
	spec.Kubernetes.LocalVolumes = []config.LocalVolumeSpec{{Name: "data", SizeGiB: 20}}
	spec.Security.NamespacePSA = []config.NamespacePSASpec{
		{Name: "kube-system", Enforce: config.PSALevelPrivileged},
		{Name: "berth-system", Enforce: config.PSALevelRestricted},
		{Name: "workloads", Enforce: config.PSALevelBaseline},
	}
	spec.Security.PolicyLock.ExtraNamespaces = []string{"locked-ns", "workloads"}
	spec.Network.ExposedServices = []config.ExposedServiceSpec{
		{
			Name:                  "demo-web",
			VIP:                   "10.99.1.10",
			Ports:                 []config.ServicePortSpec{{Name: "https", Port: 443, TargetPort: "8443", Protocol: "TCP"}},
			Selector:              map[string]string{"app": "demo-web"},
			BackendNamespace:      "exposed-app",
			BackendServiceAccount: "demo-sa",
			DNSName:               "demo.cluster.internal",
			AllowedPeerCIDRs:      []string{"10.99.0.10/32"},
		},
	}
	spec.ApplyDefaults()
	require.NoError(t, spec.Validate())

	now := time.Now().UTC()
	events := &[]string{}
	ssh := &fakeGuestSSH{
		events:        events,
		bootstrapOut:  pki.serverCAPEM,
		kubeconfigOut: pki.mintOperatorKubeconfig(t, OperatorCommonName, []string{OperatorGroup}, now.Add(-time.Minute), now.Add(time.Hour), false, "", nil),
	}
	ops := &fakeGuestOps{events: events}
	applier := &fakeK8sApplier{
		events:         events,
		kubeSystemJSON: []byte(`{"metadata":{"labels":{"pod-security.kubernetes.io/enforce":"privileged","pod-security.kubernetes.io/warn":"restricted","pod-security.kubernetes.io/audit":"restricted"}}}`),
	}
	provider := &fakeManifestProvider{
		ciliumYAML:    []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cilium-marker\n  namespace: kube-system\n"),
		policiesYAML:  []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: policies-marker\n  namespace: kube-system\n"),
		admissionYAML: []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: admission-marker\n  namespace: kube-system\n"),
	}

	opts := PhaseBOptions{
		K3sBinaryPath:   k3sPath,
		K3sBinarySHA256: k3sSHA,
		K8sAPICAPath:    filepath.Join(tmpDir, "k8s-api-ca.pem"),
		Lease: transport.LeaseTuple{
			BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
			VMNetGateway: netip.MustParseAddr("192.168.64.1"),
			VMIP:         netip.MustParseAddr("192.168.64.5"),
		},
		SSHReadyTimeout:  10 * time.Second,
		PollInterval:     time.Second,
		ReadinessTimeout: 5 * time.Second,
	}
	deps := PhaseBDeps{
		SSH:       ssh,
		Ops:       ops,
		Manifests: provider,
		Clock:     &fakeClock{now: now},
		NewK8sClient: func(_ *config.ClusterSpec, caPEM, kubeconfigYAML []byte) (K8sApplier, error) {
			require.NotEmpty(t, caPEM)
			require.NotEmpty(t, kubeconfigYAML)
			return applier, nil
		},
	}
	return spec, opts, deps, events, ssh, ops, applier, provider
}

func TestBootstrapPhaseBFullSequenceAndOrdering(t *testing.T) {
	t.Parallel()

	spec, opts, deps, events, ssh, ops, applier, _ := newTestPhaseBHarness(t)
	ssh.sshReadyFailures = 1
	deps.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	// Exercise transient 404, 503, io.EOF, and partial CRD discovery before full cilium.io/v2 readiness.
	applier.ciliumV2Handler = func(call int) ([]byte, error) {
		switch call {
		case 1:
			return nil, &APIStatusError{Method: http.MethodGet, Path: ciliumV2APIPath, StatusCode: http.StatusNotFound, Body: "not found"}
		case 2:
			return nil, &APIStatusError{Method: http.MethodGet, Path: ciliumV2APIPath, StatusCode: http.StatusServiceUnavailable, Body: "apiserver restarting"}
		case 3:
			return nil, io.EOF
		case 4:
			return []byte(`{"resources":[{"name":"ciliumnetworkpolicies"}]}`), nil
		default:
			return []byte(`{"resources":[{"name":"ciliumloadbalancerippools"},{"name":"ciliumclusterwidenetworkpolicies"},{"name":"ciliumnetworkpolicies"}]}`), nil
		}
	}

	require.NoError(t, BootstrapPhaseB(context.Background(), spec, opts, deps))

	// Verify streamed k3s binary bytes matched the verified file descriptor.
	assert.Equal(t, []byte("synthetic-k3s-arm64-binary-payload"), ssh.streamedK3sBytes)

	// Verify persisted /var/db/berth/k8s-api-ca.pem exists with 0600 permissions and valid CA content.
	info, err := os.Stat(opts.K8sAPICAPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	persistedCA, err := os.ReadFile(opts.K8sAPICAPath)
	require.NoError(t, err)
	assert.Equal(t, ssh.bootstrapOut, persistedCA)

	// Verify local-path helper image was pre-pulled using the canonical digest ref.
	assert.Equal(t, DefaultLocalPathHelperImage, ops.prePulledRef)
	assert.Equal(t, 1, ops.closeCount)

	// Verify strict security ordering across every Phase B step:
	// kube-system PSA read-back precedes Cilium; Cilium DS + operator + cilium.io/v2 CRDs
	// precede CoreDNS, storage, managed namespaces, and Cilium policies.
	wantEvents := []string{
		"ssh:true",
		"ssh:true",
		"ops:maint-open:pull",
		"ssh:berth-bootstrap-k3s",
		"ssh:berth-kubeconfig",
		"k8s:readyz",
		"k8s:patch:/api/v1/namespaces/kube-system",
		"k8s:get:/api/v1/namespaces/kube-system",
		"ops:image-pre-pull",
		"k8s:apply:cilium",
		"k8s:wait-ds:kube-system/cilium",
		"k8s:wait-deploy:kube-system/cilium-operator",
		"k8s:get:/apis/cilium.io/v2",
		"k8s:get:/apis/cilium.io/v2",
		"k8s:get:/apis/cilium.io/v2",
		"k8s:get:/apis/cilium.io/v2",
		"k8s:get:/apis/cilium.io/v2",
		"k8s:apply:coredns",
		"k8s:apply:static-pvs",
		"k8s:apply:local-path",
		"k8s:apply:namespaces",
		"k8s:apply:policies",
		"k8s:apply:admission",
		"k8s:wait-deploy:kube-system/coredns",
		"k8s:wait-deploy:kube-system/local-path-provisioner",
		"ops:maint-close",
	}
	assert.Equal(t, wantEvents, *events)

	// Managed namespaces doc must deterministically include berth-system, exposed-app,
	// locked-ns, and workloads in sorted order (excluding kube-system) with proper PSA labels.
	var nsDoc string
	for _, doc := range applier.appliedDocs {
		if strings.Contains(doc, "name: berth-system") {
			nsDoc = doc
			break
		}
	}
	nsDocs := decodeAllYAMLDocs(t, nsDoc)
	require.Len(t, nsDocs, 4)
	var gotNames []string
	for _, d := range nsDocs {
		meta := d["metadata"].(map[string]any)
		gotNames = append(gotNames, meta["name"].(string))
	}
	assert.Equal(t, []string{"berth-system", "exposed-app", "locked-ns", "workloads"}, gotNames)

	exposedNS := findDocByKindAndName(t, nsDocs, "Namespace", "exposed-app")
	exposedLabels := exposedNS["metadata"].(map[string]any)["labels"].(map[string]any)
	assert.Equal(t, config.PSALevelRestricted, exposedLabels[psaEnforceLabel])
	assert.Equal(t, "latest", exposedLabels[psaEnforceVersionLabel])

	lockedNS := findDocByKindAndName(t, nsDocs, "Namespace", "locked-ns")
	lockedLabels := lockedNS["metadata"].(map[string]any)["labels"].(map[string]any)
	assert.Equal(t, config.PSALevelRestricted, lockedLabels[psaEnforceLabel])

	workloadsNS := findDocByKindAndName(t, nsDocs, "Namespace", "workloads")
	workloadsLabels := workloadsNS["metadata"].(map[string]any)["labels"].(map[string]any)
	assert.Equal(t, config.PSALevelBaseline, workloadsLabels[psaEnforceLabel])
	assert.Equal(t, config.PSALevelRestricted, workloadsLabels[psaWarnLabel])
	assert.Equal(t, config.PSALevelRestricted, workloadsLabels[psaAuditLabel])
}

func TestBootstrapPhaseBGuardsAndCleanupOnFailure(t *testing.T) {
	t.Parallel()

	t.Run("rejects invalid server-ca.crt before persisting k8s-api-ca.pem and still closes maintenance", func(t *testing.T) {
		t.Parallel()
		spec, opts, deps, _, ssh, ops, _, _ := newTestPhaseBHarness(t)
		ssh.bootstrapOut = []byte("not-a-valid-ca-cert")

		err := BootstrapPhaseB(context.Background(), spec, opts, deps)
		require.ErrorContains(t, err, "validate guest server-ca.crt")
		_, statErr := os.Stat(opts.K8sAPICAPath)
		require.ErrorIs(t, statErr, os.ErrNotExist, "invalid CA PEM must never be written to disk")
		assert.Equal(t, 1, ops.closeCount, "deferred MaintClose must always run")
	})

	t.Run("aborts BEFORE Cilium install when kube-system PSA read-back mismatches", func(t *testing.T) {
		t.Parallel()
		spec, opts, deps, _, _, ops, applier, provider := newTestPhaseBHarness(t)
		applier.kubeSystemJSON = []byte(`{"metadata":{"labels":{"pod-security.kubernetes.io/enforce":"restricted","pod-security.kubernetes.io/warn":"restricted","pod-security.kubernetes.io/audit":"restricted"}}}`)

		err := BootstrapPhaseB(context.Background(), spec, opts, deps)
		require.ErrorContains(t, err, "kube-system read-back label")
		assert.False(t, provider.ciliumCalled, "Cilium must never install when kube-system PSA read-back fails")
		assert.Empty(t, applier.appliedDocs)
		assert.Equal(t, 1, ops.closeCount)
	})

	t.Run("closes maintenance with fresh non-cancelled context even when caller ctx is cancelled", func(t *testing.T) {
		t.Parallel()
		spec, opts, deps, _, _, ops, applier, _ := newTestPhaseBHarness(t)
		ctx, cancel := context.WithCancel(context.Background())
		var closeCtxErr error
		ops.maintCloseFn = func(c context.Context) error {
			closeCtxErr = c.Err()
			return nil
		}
		applier.waitDeployErr = errors.New("wait aborted")
		// Cancel caller context during pre-pull to simulate mid-bootstrap cancellation.
		ops.prePullErr = errors.New("pre-pull interrupted")
		cancel()

		// Run waitGuestSSHReady under non-cancelled parent? Use a fresh harness where ctx cancels right after MaintOpen.
		spec2, opts2, deps2, _, _, ops2, applier2, _ := newTestPhaseBHarness(t)
		ctx2, cancel2 := context.WithCancel(context.Background())
		ops2.maintCloseFn = func(c context.Context) error {
			closeCtxErr = c.Err()
			return nil
		}
		applier2.readyzErr = errors.New("cancelled")
		deps2.NewK8sClient = func(_ *config.ClusterSpec, _, _ []byte) (K8sApplier, error) {
			cancel2()
			return applier2, nil
		}

		err := BootstrapPhaseB(ctx2, spec2, opts2, deps2)
		require.Error(t, err)
		assert.Equal(t, 1, ops2.closeCount)
		assert.NoError(t, closeCtxErr, "deferred MaintClose must use context.WithoutCancel")
		_ = ctx
		_ = spec
		_ = opts
		_ = deps
		_ = ops
		_ = applier
	})

	t.Run("mid-bootstrap failures always trigger deferred MaintClose", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			mutate  func(opts *PhaseBOptions, ssh *fakeGuestSSH, ops *fakeGuestOps, applier *fakeK8sApplier, provider *fakeManifestProvider)
			wantErr string
		}{
			{
				name: "k3s binary SHA mismatch",
				mutate: func(opts *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, _ *fakeK8sApplier, _ *fakeManifestProvider) {
					opts.K3sBinarySHA256 = strings.Repeat("f", 64)
				},
				wantErr: "SHA-256 mismatch",
			},
			{
				name: "bootstrap ssh error",
				mutate: func(_ *PhaseBOptions, ssh *fakeGuestSSH, _ *fakeGuestOps, _ *fakeK8sApplier, _ *fakeManifestProvider) {
					ssh.bootstrapErr = errors.New("bootstrap failed")
				},
				wantErr: "bootstrap failed",
			},
			{
				name: "kubeconfig ssh error",
				mutate: func(_ *PhaseBOptions, ssh *fakeGuestSSH, _ *fakeGuestOps, _ *fakeK8sApplier, _ *fakeManifestProvider) {
					ssh.kubeconfigErr = errors.New("kubeconfig failed")
				},
				wantErr: "kubeconfig failed",
			},
			{
				name: "kube-system patch error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.patchErr = errors.New("patch denied")
				},
				wantErr: "label kube-system PSA",
			},
			{
				name: "kube-system get error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.getErr = errors.New("get denied")
				},
				wantErr: "read back kube-system PSA",
			},
			{
				name: "image pre-pull error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, ops *fakeGuestOps, _ *fakeK8sApplier, _ *fakeManifestProvider) {
					ops.prePullErr = errors.New("registry timeout")
				},
				wantErr: "pre-pull local-path helper image",
			},
			{
				name: "empty cilium manifest",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, _ *fakeK8sApplier, provider *fakeManifestProvider) {
					provider.ciliumYAML = nil
				},
				wantErr: "cilium manifests must not be empty",
			},
			{
				name: "render cilium error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, _ *fakeK8sApplier, provider *fakeManifestProvider) {
					provider.ciliumErr = errors.New("helm failed")
				},
				wantErr: "render Cilium manifests",
			},
			{
				name: "apply cilium error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.applyErrAt = "cilium"
				},
				wantErr: "apply Cilium manifests",
			},
			{
				name: "apply coredns error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.applyErrAt = "coredns"
				},
				wantErr: "apply CoreDNS manifests",
			},
			{
				name: "apply static-pvs error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.applyErrAt = "static-pvs"
				},
				wantErr: "apply static local PV manifests",
			},
			{
				name: "apply local-path error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.applyErrAt = "local-path"
				},
				wantErr: "apply local-path-provisioner manifests",
			},
			{
				name: "apply namespaces error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.applyErrAt = "namespaces"
				},
				wantErr: "apply managed PSA namespaces",
			},
			{
				name: "render policies error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, _ *fakeK8sApplier, provider *fakeManifestProvider) {
					provider.policiesErr = errors.New("policy render failed")
				},
				wantErr: "render network policy manifests",
			},
			{
				name: "empty policies manifest",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, _ *fakeK8sApplier, provider *fakeManifestProvider) {
					provider.policiesYAML = nil
				},
				wantErr: "network policy manifests must not be empty",
			},
			{
				name: "apply policies error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.applyErrAt = "policies"
				},
				wantErr: "apply network policy manifests",
			},
			{
				name: "render admission error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, _ *fakeK8sApplier, provider *fakeManifestProvider) {
					provider.admissionErr = errors.New("admission render failed")
				},
				wantErr: "render admission policy manifests",
			},
			{
				name: "empty admission manifest",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, _ *fakeK8sApplier, provider *fakeManifestProvider) {
					provider.admissionYAML = nil
				},
				wantErr: "admission policy manifests must not be empty",
			},
			{
				name: "apply admission error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.applyErrAt = "admission"
				},
				wantErr: "apply admission policy manifests",
			},
			{
				name: "cilium daemonset wait error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.waitDSErr = errors.New("cilium not ready")
				},
				wantErr: "wait for cilium DaemonSet",
			},
			{
				name: "cilium operator wait error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.waitDeployErrAt = "kube-system/cilium-operator"
					applier.waitDeployErr = errors.New("operator not ready")
				},
				wantErr: "wait for cilium-operator Deployment",
			},
			{
				name: "cilium.io/v2 CRD timeout on 404 blocks policies",
				mutate: func(opts *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					opts.ReadinessTimeout = 2 * time.Second
					opts.PollInterval = time.Second
					applier.ciliumV2Handler = func(_ int) ([]byte, error) {
						return nil, &APIStatusError{Method: http.MethodGet, Path: ciliumV2APIPath, StatusCode: http.StatusNotFound, Body: "not found"}
					}
				},
				wantErr: "HTTP 404",
			},
			{
				name: "cilium.io/v2 CRD timeout on transient 503 blocks policies",
				mutate: func(opts *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					opts.ReadinessTimeout = 2 * time.Second
					opts.PollInterval = time.Second
					applier.ciliumV2Handler = func(_ int) ([]byte, error) {
						return nil, &APIStatusError{Method: http.MethodGet, Path: ciliumV2APIPath, StatusCode: http.StatusServiceUnavailable, Body: "unavailable"}
					}
				},
				wantErr: "HTTP 503",
			},
			{
				name: "cilium.io/v2 CRD timeout on incomplete list blocks policies",
				mutate: func(opts *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					opts.ReadinessTimeout = 2 * time.Second
					opts.PollInterval = time.Second
					applier.ciliumV2Handler = func(_ int) ([]byte, error) {
						return []byte(`{"resources":[{"name":"ciliumnetworkpolicies"}]}`), nil
					}
				},
				wantErr: "missing resources: ciliumloadbalancerippools,ciliumclusterwidenetworkpolicies",
			},
			{
				name: "cilium.io/v2 CRD non-404 error fails immediately",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.ciliumV2Handler = func(_ int) ([]byte, error) {
						return nil, &APIStatusError{Method: http.MethodGet, Path: ciliumV2APIPath, StatusCode: http.StatusForbidden, Body: "denied"}
					}
				},
				wantErr: "query /apis/cilium.io/v2 CRD discovery",
			},
			{
				name: "coredns deployment wait error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.waitDeployErrAt = "kube-system/coredns"
					applier.waitDeployErr = errors.New("coredns not ready")
				},
				wantErr: "coredns not ready",
			},
			{
				name: "local-path-provisioner deployment wait error",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, _ *fakeGuestOps, applier *fakeK8sApplier, _ *fakeManifestProvider) {
					applier.waitDeployErrAt = "kube-system/local-path-provisioner"
					applier.waitDeployErr = errors.New("provisioner not ready")
				},
				wantErr: "provisioner not ready",
			},
			{
				name: "final MaintClose failure triggers deferred fail-closed retry",
				mutate: func(_ *PhaseBOptions, _ *fakeGuestSSH, ops *fakeGuestOps, _ *fakeK8sApplier, _ *fakeManifestProvider) {
					ops.maintCloseFn = func(_ context.Context) error {
						return errors.New("close failed")
					}
				},
				wantErr: "close guest maintenance",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				spec, opts, deps, _, ssh, ops, applier, provider := newTestPhaseBHarness(t)
				tc.mutate(&opts, ssh, ops, applier, provider)

				err := BootstrapPhaseB(context.Background(), spec, opts, deps)
				require.ErrorContains(t, err, tc.wantErr)
				if strings.Contains(tc.name, "cilium.io/v2 CRD") {
					assert.Len(t, applier.appliedDocs, 1, "only Cilium may be applied before cilium.io/v2 CRDs are ready")
				}
				if tc.name == "final MaintClose failure triggers deferred fail-closed retry" {
					assert.Equal(t, 2, ops.closeCount, "failed final MaintClose must trigger one deferred fail-closed retry")
				} else {
					assert.Equal(t, 1, ops.closeCount, "deferred MaintClose must run on %s", tc.name)
				}
			})
		}
	})
}

func TestBootstrapPhaseBValidationAndEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("rejects missing inputs and invalid options before touching guest", func(t *testing.T) {
		t.Parallel()
		spec, opts, deps, _, _, _, _, _ := newTestPhaseBHarness(t)

		require.Error(t, BootstrapPhaseB(context.Background(), nil, opts, deps))

		badSpec := config.DefaultSpec()
		badSpec.Metadata.Name = "BAD"
		require.Error(t, BootstrapPhaseB(context.Background(), &badSpec, opts, deps))

		noSSH := deps
		noSSH.SSH = nil
		require.Error(t, BootstrapPhaseB(context.Background(), spec, opts, noSSH))

		noOps := deps
		noOps.Ops = nil
		require.Error(t, BootstrapPhaseB(context.Background(), spec, opts, noOps))

		noManifests := deps
		noManifests.Manifests = nil
		require.Error(t, BootstrapPhaseB(context.Background(), spec, opts, noManifests))

		relBin := opts
		relBin.K3sBinaryPath = "relative/k3s"
		require.Error(t, BootstrapPhaseB(context.Background(), spec, relBin, deps))

		badSHA := opts
		badSHA.K3sBinarySHA256 = "not-hex"
		require.Error(t, BootstrapPhaseB(context.Background(), spec, badSHA, deps))

		badCA := opts
		badCA.K8sAPICAPath = "relative/ca.pem"
		require.Error(t, BootstrapPhaseB(context.Background(), spec, badCA, deps))

		emptyLease := opts
		emptyLease.Lease = transport.LeaseTuple{}
		require.Error(t, BootstrapPhaseB(context.Background(), spec, emptyLease, deps))
	})

	t.Run("rejects symlink k3s binary via O_NOFOLLOW", func(t *testing.T) {
		t.Parallel()
		spec, opts, deps, _, _, ops, _, _ := newTestPhaseBHarness(t)
		linkPath := filepath.Join(filepath.Dir(opts.K3sBinaryPath), "k3s-link")
		require.NoError(t, os.Symlink(opts.K3sBinaryPath, linkPath))
		opts.K3sBinaryPath = linkPath

		err := BootstrapPhaseB(context.Background(), spec, opts, deps)
		require.ErrorContains(t, err, "open k3s binary")
		assert.Equal(t, 1, ops.closeCount)
	})

	t.Run("SSH readiness timeout skips MaintClose while MaintOpen failure still runs deferred MaintClose", func(t *testing.T) {
		t.Parallel()
		spec, opts, deps, _, ssh, ops, _, _ := newTestPhaseBHarness(t)
		ssh.sshReadyFailures = 100
		opts.SSHReadyTimeout = 3 * time.Second
		opts.PollInterval = time.Second

		err := BootstrapPhaseB(context.Background(), spec, opts, deps)
		require.ErrorContains(t, err, "waiting for guest SSH readiness")
		assert.Equal(t, 0, ops.closeCount)

		spec2, opts2, deps2, _, _, ops2, _, _ := newTestPhaseBHarness(t)
		ops2.maintOpenErr = errors.New("lock busy")
		err = BootstrapPhaseB(context.Background(), spec2, opts2, deps2)
		require.ErrorContains(t, err, "open guest pull maintenance window")
		assert.Equal(t, 1, ops2.closeCount, "deferred MaintClose must run even when MaintOpen returns an error")
	})

	t.Run("rejects non-restricted berth-system PSA enforce in renderManagedNamespaces and BootstrapPhaseB", func(t *testing.T) {
		t.Parallel()
		spec, opts, deps, _, _, ops, _, _ := newTestPhaseBHarness(t)
		spec.Security.NamespacePSA = []config.NamespacePSASpec{
			{Name: "berth-system", Enforce: config.PSALevelBaseline, Warn: config.PSALevelRestricted, Audit: config.PSALevelRestricted},
		}
		require.NoError(t, spec.Validate())

		_, err := renderManagedNamespaces(spec)
		require.ErrorContains(t, err, "berth-system PSA enforce")

		err = BootstrapPhaseB(context.Background(), spec, opts, deps)
		require.ErrorContains(t, err, "berth-system PSA enforce")
		assert.Equal(t, 1, ops.closeCount)
	})

	t.Run("RealClock Now and Sleep honor duration and context cancellation", func(t *testing.T) {
		t.Parallel()
		var clk RealClock
		assert.False(t, clk.Now().IsZero())
		require.NoError(t, clk.Sleep(context.Background(), time.Millisecond))
		require.NoError(t, clk.Sleep(context.Background(), 0))

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		require.ErrorIs(t, clk.Sleep(ctx, time.Second), context.Canceled)
	})
}
