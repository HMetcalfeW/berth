package distro

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/transport"
)

const (
	defaultSSHReadyTimeout   = 3 * time.Minute
	defaultSSHPollInterval   = 2 * time.Second
	defaultMaintCloseTimeout = 15 * time.Second

	psaEnforceLabel        = "pod-security.kubernetes.io/enforce"
	psaEnforceVersionLabel = "pod-security.kubernetes.io/enforce-version"
	psaWarnLabel           = "pod-security.kubernetes.io/warn"
	psaWarnVersionLabel    = "pod-security.kubernetes.io/warn-version"
	psaAuditLabel          = "pod-security.kubernetes.io/audit"
	psaAuditVersionLabel   = "pod-security.kubernetes.io/audit-version"
	ciliumV2APIPath        = "/apis/cilium.io/v2"
)

var requiredCiliumV2Resources = []string{
	"ciliumloadbalancerippools",
	"ciliumclusterwidenetworkpolicies",
	"ciliumnetworkpolicies",
}

// GuestSSH executes fixed commands on the guest over hardened OpenSSH.
// *transport.SSHClient implements this interface directly.
type GuestSSH interface {
	Run(ctx context.Context, stdin io.Reader, remoteArgs ...string) (transport.CmdResult, error)
}

// GuestOps controls guest maintenance windows and digest-pinned image pre-pulling.
// *transport.Controller implements this interface directly.
type GuestOps interface {
	MaintOpen(ctx context.Context, mode string, ttlSeconds int) error
	MaintClose(ctx context.Context) error
	ImagePrePull(ctx context.Context, digestRef string) error
}

// K8sApplier captures the Kubernetes API operations needed during Phase B
// bootstrap and runtime lease reconciliation. *K8sClient implements this interface.
type K8sApplier interface {
	Readyz(ctx context.Context) error
	ApplyManifest(ctx context.Context, yamlDoc []byte) error
	GetObject(ctx context.Context, apiPath string) ([]byte, error)
	PatchJSONMerge(ctx context.Context, apiPath string, patchBytes []byte) error
	PatchConfigMapData(ctx context.Context, namespace, name string, data map[string]string) error
	PatchDeploymentPodAnnotation(ctx context.Context, namespace, name, key, value string) error
	WaitDeploymentReady(ctx context.Context, namespace, name string, timeout time.Duration) error
	WaitDaemonSetReady(ctx context.Context, namespace, name string, timeout time.Duration) error
}

// K8sClientFactory constructs a pinned K8sApplier from cluster spec, persisted
// server CA PEM, and ephemeral operator kubeconfig bytes.
type K8sClientFactory func(spec *config.ClusterSpec, caPEM, kubeconfigYAML []byte) (K8sApplier, error)

// ManifestProvider supplies Cilium, network policy/IPPool, and ValidatingAdmissionPolicy
// manifests applied during Phase B bootstrap.
type ManifestProvider interface {
	RenderCilium(ctx context.Context, spec *config.ClusterSpec) ([]byte, error)
	RenderPolicies(ctx context.Context, spec *config.ClusterSpec, lease transport.LeaseTuple) ([]byte, error)
	RenderAdmission(ctx context.Context, spec *config.ClusterSpec) ([]byte, error)
}

// Clock abstracts wall-clock reads and cancellable waits for deterministic tests.
type Clock interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration) error
}

// RealClock implements Clock backed by the standard time package.
type RealClock struct{}

// Now returns the current system time.
func (RealClock) Now() time.Time {
	return time.Now()
}

// Sleep waits for d or returns early if ctx is cancelled.
func (RealClock) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// PhaseBOptions configures artifacts, lease values, and timeouts for BootstrapPhaseB.
type PhaseBOptions struct {
	K3sBinaryPath     string
	K3sBinarySHA256   string
	K8sAPICAPath      string
	Lease             transport.LeaseTuple
	MaintTTLSeconds   int
	SSHReadyTimeout   time.Duration
	PollInterval      time.Duration
	ReadinessTimeout  time.Duration
	MaintCloseTimeout time.Duration
}

// PhaseBDeps groups injectable runtime collaborators for BootstrapPhaseB.
type PhaseBDeps struct {
	SSH          GuestSSH
	Ops          GuestOps
	NewK8sClient K8sClientFactory
	Manifests    ManifestProvider
	Clock        Clock
	Logger       *slog.Logger
}

// BootstrapPhaseB executes the Phase B host-driven Kubernetes bootstrap sequence
// in strict security order:
//  1. Wait for guest .254 SSH readiness.
//  2. Open pull-only guest maintenance window (with fail-closed deferred close).
//  3. Stream single-fd SHA-256-verified k3s-arm64 into berth-bootstrap-k3s,
//     validate server-ca.crt, and atomically persist /var/db/berth/k8s-api-ca.pem.
//  4. Mint ephemeral <=8h operator kubeconfig and construct pinned K8sClient.
//  5. Label kube-system PSA privileged/restricted/restricted and read back & verify
//     BEFORE installing Cilium.
//  6. Pre-pull & CRI-pin the local-path helper image while maintenance is open.
//  7. Apply Cilium -> CoreDNS .10 -> static local PVs + local-path-provisioner ->
//     berth-system + namespacePSA[] -> Cilium policies + IPPool + all-NS default-deny
//     NetworkPolicies -> inline-CEL VAPs.
//  8. Wait for Cilium, CoreDNS, and local-path-provisioner readiness, then close maintenance.
func BootstrapPhaseB(ctx context.Context, spec *config.ClusterSpec, opts PhaseBOptions, deps PhaseBDeps) (retErr error) {
	log := defaultLogger(deps.Logger).With("func", "BootstrapPhaseB")
	if err := validatePhaseBInputs(spec, &opts, &deps); err != nil {
		return err
	}

	// Step 1: Wait for guest .254 WireGuard + SSH transport readiness.
	if err := waitGuestSSHReady(ctx, deps.SSH, deps.Clock, opts.SSHReadyTimeout, opts.PollInterval); err != nil {
		return err
	}
	log.Info("guest SSH ready over operator tunnel")

	// Step 2: Register fail-closed deferred closure BEFORE opening maintenance so an
	// SSH drop after guest commit never leaves the 30-minute maintenance window open.
	maintOpen := true
	defer func() {
		if !maintOpen {
			return
		}
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), opts.MaintCloseTimeout)
		defer cancel()
		if closeErr := deps.Ops.MaintClose(closeCtx); closeErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close guest maintenance during cleanup: %w", closeErr))
		}
	}()
	if err := deps.Ops.MaintOpen(ctx, transport.MaintModePull, opts.MaintTTLSeconds); err != nil {
		return fmt.Errorf("open guest pull maintenance window: %w", err)
	}

	// Step 3: Single-fd SHA-256 verify & stream k3s-arm64, validate server-ca.crt, persist atomically.
	caPEM, err := bootstrapGuestK3sAndPersistCA(ctx, deps.SSH, deps.Clock.Now(), opts.K3sBinaryPath, opts.K3sBinarySHA256, opts.K8sAPICAPath)
	if err != nil {
		return err
	}
	log.Info("k3s bootstrapped and server CA persisted", "ca_path", opts.K8sAPICAPath)

	// Step 4: Mint ephemeral <=8h operator kubeconfig and build pinned K8sClient.
	k8sClient, err := mintAndBuildK8sClient(ctx, spec, caPEM, deps.SSH, deps.NewK8sClient)
	if err != nil {
		return err
	}
	if err := k8sClient.Readyz(ctx); err != nil {
		return fmt.Errorf("verify Kubernetes API /readyz over mTLS: %w", err)
	}

	// Step 5: Label kube-system PSA and read back BEFORE Cilium installs.
	if err := enforceAndVerifyKubeSystemPSA(ctx, k8sClient); err != nil {
		return err
	}
	log.Info("kube-system PSA labels enforced and verified")

	// Step 6: Pre-pull & CRI-pin local-path helper image while maintenance is open.
	helperImage, err := EffectiveLocalPathHelperImage(spec)
	if err != nil {
		return err
	}
	if err := deps.Ops.ImagePrePull(ctx, helperImage); err != nil {
		return fmt.Errorf("pre-pull local-path helper image %s: %w", helperImage, err)
	}

	// Step 7: Apply cluster manifests in strict dependency and security order
	// (waiting for Cilium readiness and cilium.io/v2 CRDs before applying Cilium policies).
	if err := applyPhaseBManifests(ctx, spec, opts, deps.Clock, deps.Manifests, k8sClient); err != nil {
		return err
	}

	// Step 8: Wait for CoreDNS and local-path-provisioner readiness, then close maintenance.
	if err := waitCoreWorkloadsReady(ctx, k8sClient, opts.ReadinessTimeout); err != nil {
		return err
	}
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), opts.MaintCloseTimeout)
	defer cancel()
	if err := deps.Ops.MaintClose(closeCtx); err != nil {
		return fmt.Errorf("close guest maintenance after Phase B readiness: %w", err)
	}
	maintOpen = false
	log.Info("Phase B bootstrap completed cleanly")
	return nil
}

func validatePhaseBInputs(spec *config.ClusterSpec, opts *PhaseBOptions, deps *PhaseBDeps) error {
	if spec == nil {
		return errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return fmt.Errorf("invalid cluster spec: %w", err)
	}
	if deps.SSH == nil {
		return errors.New("PhaseBDeps.SSH is required")
	}
	if deps.Ops == nil {
		return errors.New("PhaseBDeps.Ops is required")
	}
	if deps.Manifests == nil {
		return errors.New("PhaseBDeps.Manifests is required")
	}
	if deps.Clock == nil {
		deps.Clock = RealClock{}
	}
	if deps.NewK8sClient == nil {
		deps.NewK8sClient = func(s *config.ClusterSpec, caPEM, kubeconfigYAML []byte) (K8sApplier, error) {
			return NewK8sClient(s, caPEM, kubeconfigYAML)
		}
	}
	if !isCleanAbsPath(opts.K3sBinaryPath) {
		return fmt.Errorf("k3sBinaryPath %q must be a clean absolute path", opts.K3sBinaryPath)
	}
	if !isLowerHex64(opts.K3sBinarySHA256) {
		return fmt.Errorf("k3sBinarySHA256 %q must be 64 lowercase hex characters", opts.K3sBinarySHA256)
	}
	if opts.K8sAPICAPath == "" {
		opts.K8sAPICAPath = transport.DefaultPaths().K8sAPICA
	}
	if !isCleanAbsPath(opts.K8sAPICAPath) {
		return fmt.Errorf("k8sAPICAPath %q must be a clean absolute path", opts.K8sAPICAPath)
	}
	if !opts.Lease.IsComplete() {
		return errors.New("PhaseBOptions.Lease must contain valid bridge subnet, vmnet gateway, and VM IP")
	}
	if opts.MaintTTLSeconds == 0 {
		opts.MaintTTLSeconds = transport.MaxMaintTTLSeconds
	}
	if opts.SSHReadyTimeout <= 0 {
		opts.SSHReadyTimeout = defaultSSHReadyTimeout
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = defaultSSHPollInterval
	}
	if opts.ReadinessTimeout <= 0 {
		opts.ReadinessTimeout = defaultReadyTimeout
	}
	if opts.MaintCloseTimeout <= 0 {
		opts.MaintCloseTimeout = defaultMaintCloseTimeout
	}
	return nil
}

func waitGuestSSHReady(ctx context.Context, ssh GuestSSH, clk Clock, timeout, interval time.Duration) error {
	deadline := clk.Now().Add(timeout)
	var lastErr error
	for {
		_, err := ssh.Run(ctx, nil, "true")
		if err == nil {
			return nil
		}
		lastErr = err
		if !clk.Now().Before(deadline) {
			return fmt.Errorf("timed out after %s waiting for guest SSH readiness: %w", timeout, lastErr)
		}
		if err := clk.Sleep(ctx, interval); err != nil {
			return fmt.Errorf("wait for guest SSH readiness: %w", err)
		}
	}
}

func bootstrapGuestK3sAndPersistCA(
	ctx context.Context,
	ssh GuestSSH,
	now time.Time,
	binPath, expectedSHA, caDstPath string,
) ([]byte, error) {
	f, err := openAndVerifyRegularFileSHA256(binPath, expectedSHA)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	res, err := ssh.Run(ctx, f, "sudo", "-n", BootstrapScriptPath)
	if err != nil {
		return nil, fmt.Errorf("run guest %s: %w", BootstrapScriptPath, err)
	}
	if _, err := validateServerCAPEMAt(res.Stdout, now); err != nil {
		return nil, fmt.Errorf("validate guest server-ca.crt before persisting: %w", err)
	}
	if err := writeFileAtomic(caDstPath, res.Stdout, 0o600); err != nil {
		return nil, fmt.Errorf("persist %s: %w", caDstPath, err)
	}
	return res.Stdout, nil
}

func openAndVerifyRegularFileSHA256(path, expectedSHA string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open k3s binary %q: %w", path, err)
	}
	if fd < 0 {
		return nil, fmt.Errorf("open k3s binary %q: invalid file descriptor", path)
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat k3s binary %q: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		_ = f.Close()
		return nil, fmt.Errorf("k3s binary %q must be a non-empty regular file", path)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("hash k3s binary %q: %w", path, err)
	}
	actualSHA := hex.EncodeToString(h.Sum(nil))
	if actualSHA != expectedSHA {
		_ = f.Close()
		return nil, fmt.Errorf("k3s binary %q SHA-256 mismatch: got %s, want %s", path, actualSHA, expectedSHA)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("rewind k3s binary %q: %w", path, err)
	}
	return f, nil
}

func mintAndBuildK8sClient(
	ctx context.Context,
	spec *config.ClusterSpec,
	caPEM []byte,
	ssh GuestSSH,
	factory K8sClientFactory,
) (K8sApplier, error) {
	res, err := ssh.Run(ctx, nil, "sudo", "-n", KubeconfigScriptPath)
	if err != nil {
		return nil, fmt.Errorf("mint operator kubeconfig via %s: %w", KubeconfigScriptPath, err)
	}
	client, err := factory(spec, caPEM, res.Stdout)
	if err != nil {
		return nil, fmt.Errorf("construct pinned K8sClient: %w", err)
	}
	return client, nil
}

type namespaceMetadataDoc struct {
	Metadata struct {
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
}

func enforceAndVerifyKubeSystemPSA(ctx context.Context, client K8sApplier) error {
	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"labels": map[string]string{
				psaEnforceLabel:        config.PSALevelPrivileged,
				psaEnforceVersionLabel: "latest",
				psaWarnLabel:           config.PSALevelRestricted,
				psaWarnVersionLabel:    "latest",
				psaAuditLabel:          config.PSALevelRestricted,
				psaAuditVersionLabel:   "latest",
			},
		},
	})
	if err != nil {
		return fmt.Errorf("marshal kube-system PSA patch: %w", err)
	}
	const kubeSystemPath = "/api/v1/namespaces/kube-system"
	if err := client.PatchJSONMerge(ctx, kubeSystemPath, patch); err != nil {
		return fmt.Errorf("label kube-system PSA: %w", err)
	}
	raw, err := client.GetObject(ctx, kubeSystemPath)
	if err != nil {
		return fmt.Errorf("read back kube-system PSA labels: %w", err)
	}
	var ns namespaceMetadataDoc
	if err := json.Unmarshal(raw, &ns); err != nil {
		return fmt.Errorf("decode kube-system namespace read-back: %w", err)
	}
	want := map[string]string{
		psaEnforceLabel: config.PSALevelPrivileged,
		psaWarnLabel:    config.PSALevelRestricted,
		psaAuditLabel:   config.PSALevelRestricted,
	}
	for key, expected := range want {
		if got := ns.Metadata.Labels[key]; got != expected {
			return fmt.Errorf("kube-system read-back label %s=%q, want %q", key, got, expected)
		}
	}
	return nil
}

func applyPhaseBManifests(
	ctx context.Context,
	spec *config.ClusterSpec,
	opts PhaseBOptions,
	clk Clock,
	provider ManifestProvider,
	client K8sApplier,
) error {
	// 7.1 Cilium CNI, followed immediately by Cilium DaemonSet/operator readiness
	// and /apis/cilium.io/v2 CRD availability before Cilium policy objects are applied.
	ciliumYAML, err := provider.RenderCilium(ctx, spec)
	if err != nil {
		return fmt.Errorf("render Cilium manifests: %w", err)
	}
	if len(bytes.TrimSpace(ciliumYAML)) == 0 {
		return errors.New("cilium manifests must not be empty")
	}
	if err := client.ApplyManifest(ctx, ciliumYAML); err != nil {
		return fmt.Errorf("apply Cilium manifests: %w", err)
	}
	if err := waitCiliumReadyAndCRDs(ctx, client, clk, opts.ReadinessTimeout, opts.PollInterval); err != nil {
		return err
	}

	// 7.2 Restricted CoreDNS .10
	coreDNSYAML, err := RenderCoreDNSManifests(spec, opts.Lease.VMNetGateway, "")
	if err != nil {
		return fmt.Errorf("render CoreDNS manifests: %w", err)
	}
	if err := client.ApplyManifest(ctx, []byte(coreDNSYAML)); err != nil {
		return fmt.Errorf("apply CoreDNS manifests: %w", err)
	}

	// 7.3 Static local PVs + local-path-provisioner (consolidated in kube-system)
	staticPVYAML, err := RenderStaticLocalPVs(spec)
	if err != nil {
		return fmt.Errorf("render static local PV manifests: %w", err)
	}
	if err := client.ApplyManifest(ctx, []byte(staticPVYAML)); err != nil {
		return fmt.Errorf("apply static local PV manifests: %w", err)
	}
	localPathYAML, err := RenderLocalPathManifests(spec)
	if err != nil {
		return fmt.Errorf("render local-path-provisioner manifests: %w", err)
	}
	if err := client.ApplyManifest(ctx, []byte(localPathYAML)); err != nil {
		return fmt.Errorf("apply local-path-provisioner manifests: %w", err)
	}

	// 7.4 Managed namespaces (berth-system + NamespacePSA + ExposedServices + PolicyLock.ExtraNamespaces)
	nsYAML, err := renderManagedNamespaces(spec)
	if err != nil {
		return fmt.Errorf("render managed PSA namespaces: %w", err)
	}
	if err := client.ApplyManifest(ctx, []byte(nsYAML)); err != nil {
		return fmt.Errorf("apply managed PSA namespaces: %w", err)
	}

	// 7.5 Cilium policies + CiliumLoadBalancerIPPool + all-NS default-deny NetworkPolicy
	policiesYAML, err := provider.RenderPolicies(ctx, spec, opts.Lease)
	if err != nil {
		return fmt.Errorf("render network policy manifests: %w", err)
	}
	if len(bytes.TrimSpace(policiesYAML)) == 0 {
		return errors.New("network policy manifests must not be empty")
	}
	if err := client.ApplyManifest(ctx, policiesYAML); err != nil {
		return fmt.Errorf("apply network policy manifests: %w", err)
	}

	// 7.6 Inline-CEL ValidatingAdmissionPolicies (berth-service-exposure, berth-policy-lock)
	admissionYAML, err := provider.RenderAdmission(ctx, spec)
	if err != nil {
		return fmt.Errorf("render admission policy manifests: %w", err)
	}
	if len(bytes.TrimSpace(admissionYAML)) == 0 {
		return errors.New("admission policy manifests must not be empty")
	}
	if err := client.ApplyManifest(ctx, admissionYAML); err != nil {
		return fmt.Errorf("apply admission policy manifests: %w", err)
	}
	return nil
}

type apiResourceListDoc struct {
	Resources []struct {
		Name string `json:"name"`
	} `json:"resources"`
}

func waitCiliumReadyAndCRDs(ctx context.Context, client K8sApplier, clk Clock, timeout, interval time.Duration) error {
	if err := client.WaitDaemonSetReady(ctx, "kube-system", "cilium", timeout); err != nil {
		return fmt.Errorf("wait for cilium DaemonSet: %w", err)
	}
	if err := client.WaitDeploymentReady(ctx, "kube-system", "cilium-operator", timeout); err != nil {
		return fmt.Errorf("wait for cilium-operator Deployment: %w", err)
	}
	deadline := clk.Now().Add(timeout)
	var lastState string
	for {
		raw, err := client.GetObject(ctx, ciliumV2APIPath)
		if err == nil {
			missing, parseErr := missingCiliumV2Resources(raw)
			if parseErr != nil {
				return fmt.Errorf("decode %s resource list: %w", ciliumV2APIPath, parseErr)
			}
			if len(missing) == 0 {
				return nil
			}
			lastState = "missing resources: " + strings.Join(missing, ",")
		} else {
			if !isRetryableK8sErr(ctx, err) {
				return fmt.Errorf("query %s CRD discovery: %w", ciliumV2APIPath, err)
			}
			lastState = err.Error()
		}
		if !clk.Now().Before(deadline) {
			return fmt.Errorf("timed out after %s waiting for %s CRDs (%s)", timeout, ciliumV2APIPath, lastState)
		}
		if err := clk.Sleep(ctx, interval); err != nil {
			return fmt.Errorf("wait for %s CRDs: %w", ciliumV2APIPath, err)
		}
	}
}

func missingCiliumV2Resources(raw []byte) ([]string, error) {
	var list apiResourceListDoc
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	present := make(map[string]struct{}, len(list.Resources))
	for _, r := range list.Resources {
		present[r.Name] = struct{}{}
	}
	var missing []string
	for _, req := range requiredCiliumV2Resources {
		if _, ok := present[req]; !ok {
			missing = append(missing, req)
		}
	}
	return missing, nil
}

type psaLevels struct {
	enforce string
	warn    string
	audit   string
}

func renderManagedNamespaces(spec *config.ClusterSpec) (string, error) {
	restricted := psaLevels{
		enforce: config.PSALevelRestricted,
		warn:    config.PSALevelRestricted,
		audit:   config.PSALevelRestricted,
	}
	byName := map[string]psaLevels{
		"berth-system": restricted,
	}
	for _, psa := range spec.Security.NamespacePSA {
		if psa.Name == "kube-system" {
			continue
		}
		if psa.Name == "berth-system" {
			if psa.Enforce != config.PSALevelRestricted {
				return "", fmt.Errorf("berth-system PSA enforce %q must be %q", psa.Enforce, config.PSALevelRestricted)
			}
			continue
		}
		byName[psa.Name] = psaLevels{
			enforce: psa.Enforce,
			warn:    psa.Warn,
			audit:   psa.Audit,
		}
	}
	for _, svc := range spec.Network.ExposedServices {
		if svc.BackendNamespace == "" || svc.BackendNamespace == "kube-system" {
			continue
		}
		if _, exists := byName[svc.BackendNamespace]; !exists {
			byName[svc.BackendNamespace] = restricted
		}
	}
	for _, ns := range spec.Security.PolicyLock.ExtraNamespaces {
		if ns == "" || ns == "kube-system" {
			continue
		}
		if _, exists := byName[ns]; !exists {
			byName[ns] = restricted
		}
	}

	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	slices.Sort(names)

	docs := make([]any, 0, len(names))
	for _, name := range names {
		lvl := byName[name]
		docs = append(docs, namespaceDoc(name, lvl.enforce, lvl.warn, lvl.audit))
	}
	return joinYAMLDocs(docs)
}

func waitCoreWorkloadsReady(ctx context.Context, client K8sApplier, timeout time.Duration) error {
	if err := client.WaitDeploymentReady(ctx, "kube-system", "coredns", timeout); err != nil {
		return fmt.Errorf("wait for coredns Deployment: %w", err)
	}
	if err := client.WaitDeploymentReady(ctx, LocalPathNamespace, "local-path-provisioner", timeout); err != nil {
		return fmt.Errorf("wait for local-path-provisioner Deployment: %w", err)
	}
	return nil
}

func defaultLogger(logger *slog.Logger) *slog.Logger {
	if logger != nil {
		return logger
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func isCleanAbsPath(p string) bool {
	return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, " \t\r\n")
}

func writeFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create parent directory %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".berth-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file %q: %w", tmpPath, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file %q: %w", tmpPath, err)
	}
	if os.Geteuid() == 0 {
		if err := tmp.Chown(0, 0); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("chown temp file %q to root:wheel: %w", tmpPath, err)
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file %q: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("rename %q to %q: %w", tmpPath, dst, err)
	}
	cleanup = false
	return nil
}
