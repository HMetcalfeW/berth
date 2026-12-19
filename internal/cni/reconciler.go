package cni

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/transport"
)

const (
	// UpstreamDNSConfigMapName is the berth-owned ConfigMap holding CoreDNS upstream forwarding config.
	UpstreamDNSConfigMapName = "berth-upstream-dns"
	// UpstreamDNSConfigKey is the CoreDNS include filename inside berth-upstream-dns.
	UpstreamDNSConfigKey = "upstream.conf"
	// AllowedZonesConfigMapName is the operator-managed CoreDNS allowed-zones ConfigMap.
	// ReconcileLease never writes or modifies this ConfigMap.
	AllowedZonesConfigMapName = "berth-allowed-zones"
	// CoreDNSDeploymentName is the CoreDNS Deployment name in kube-system.
	CoreDNSDeploymentName = "coredns"
	// UpstreamDNSAnnotationKey is the pod-template annotation reconciled on Deployment/coredns.
	UpstreamDNSAnnotationKey = "berth.io/upstream-dns-sha256"
	// GuestMaintBin is the fixed root-owned guest maintenance helper binary.
	GuestMaintBin = "/usr/local/libexec/berth-maint"
)

// Compile-time check that Reconciler implements transport.K8sReconciler.
var _ transport.K8sReconciler = (*Reconciler)(nil)

// K8sApplier abstracts direct HTTPS Kubernetes API mutations using a caller-supplied
// pinned cluster CA PEM bundle, keeping internal/cni decoupled from internal/distro.
type K8sApplier interface {
	ApplyManifest(ctx context.Context, caPEM, manifestYAML []byte) error
	PatchConfigMap(ctx context.Context, caPEM []byte, namespace, name string, data map[string]string) error
	PatchDeploymentAnnotation(ctx context.Context, caPEM []byte, namespace, name, key, value string) error
	WaitDeploymentReady(ctx context.Context, caPEM []byte, namespace, name string) error
}

// DNSProber executes the guest-side read-only local DNS probe (`dns-probe`)
// after CoreDNS policy and rollout convergence.
type DNSProber interface {
	ProbeDNS(ctx context.Context) error
}

// SSHDNSProber implements DNSProber using a hardened transport.SSHClient to
// invoke the fixed zero-argument guest helper `sudo -n /usr/local/libexec/berth-maint dns-probe`.
type SSHDNSProber struct {
	client *transport.SSHClient
}

// NewSSHDNSProber constructs an SSHDNSProber pinned to client.
func NewSSHDNSProber(client *transport.SSHClient) (*SSHDNSProber, error) {
	if client == nil {
		return nil, errors.New("ssh client must not be nil")
	}
	return &SSHDNSProber{client: client}, nil
}

// ProbeDNS executes `sudo -n /usr/local/libexec/berth-maint dns-probe` on the guest.
func (p *SSHDNSProber) ProbeDNS(ctx context.Context) error {
	if p == nil || p.client == nil {
		return errors.New("ssh dns prober is not initialized")
	}
	if _, err := p.client.Run(ctx, nil, "sudo", "-n", GuestMaintBin, "dns-probe"); err != nil {
		return fmt.Errorf("guest dns-probe: %w", err)
	}
	return nil
}

// Reconciler implements transport.K8sReconciler, applying Cilium policies,
// updating CoreDNS upstream forwarding, rolling CoreDNS, and running dns-probe
// in strict non-deadlocking order.
type Reconciler struct {
	applier   K8sApplier
	dnsProber DNSProber
	logger    *slog.Logger
}

// NewReconciler constructs a Reconciler backed by applier and dnsProber.
func NewReconciler(applier K8sApplier, dnsProber DNSProber, logger *slog.Logger) (*Reconciler, error) {
	if applier == nil {
		return nil, errors.New("k8s applier must not be nil")
	}
	if dnsProber == nil {
		return nil, errors.New("dns prober must not be nil")
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Reconciler{
		applier:   applier,
		dnsProber: dnsProber,
		logger:    logger,
	}, nil
}

// RenderUpstreamDNSConfig renders the CoreDNS upstream.conf include snippet
// forwarding permitted zones to the live IPv4 vmnet gateway on port 53.
// Returns an empty string if gw is invalid, non-IPv4, or unspecified.
func RenderUpstreamDNSConfig(gw netip.Addr) string {
	if !gw.IsValid() || !gw.Is4() || gw.IsUnspecified() {
		return ""
	}
	return "forward . " + gw.String() + ":53\n"
}

// UpstreamDNSSHA256 returns the lowercase hex SHA-256 digest of RenderUpstreamDNSConfig(gw),
// or an empty string if gw is invalid, non-IPv4, or unspecified.
func UpstreamDNSSHA256(gw netip.Addr) string {
	rendered := RenderUpstreamDNSConfig(gw)
	if rendered == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(rendered))
	return hex.EncodeToString(sum[:])
}

// ReconcileLease reconciles Kubernetes-side vmnet lease state in strict order:
//  1. Apply updated berth-deny-external-ingress CCNP and berth-coredns-egress CNP.
//  2. Patch kube-system/ConfigMap/berth-upstream-dns (never touching berth-allowed-zones),
//     reconcile berth.io/upstream-dns-sha256 on kube-system/Deployment/coredns,
//     and wait for CoreDNS rollout readiness.
//  3. Run the guest-side read-only local DNS probe.
func (r *Reconciler) ReconcileLease(
	ctx context.Context,
	spec *config.ClusterSpec,
	lease transport.LeaseTuple,
	caPEM []byte,
) error {
	if r == nil || r.applier == nil || r.dnsProber == nil {
		return errors.New("cni reconciler is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("reconcile lease canceled: %w", err)
	}
	if err := validateSpec(spec); err != nil {
		return err
	}
	if err := validateActiveLease(spec, lease); err != nil {
		return err
	}
	if len(bytes.TrimSpace(caPEM)) == 0 {
		return errors.New("k8s API CA PEM must not be empty")
	}

	log := r.log().With(
		"func", "Reconciler.ReconcileLease",
		"bridge_subnet", lease.BridgeSubnet.Masked().String(),
		"vmnet_gw", lease.VMNetGateway.String(),
		"vm_ip", lease.VMIP.String(),
	)

	// Step 1: Update Cilium ingress/egress policies FIRST so CoreDNS can reach the
	// new vmnet gateway and the new VM lease IP is exempted before rollout.
	if err := r.applyLeasePolicies(ctx, spec, lease, caPEM); err != nil {
		return err
	}

	// Step 2: Update berth-upstream-dns (never touching berth-allowed-zones),
	// reconcile the CoreDNS pod-template digest annotation, and wait for rollout.
	upstreamDigest, err := r.reconcileCoreDNSUpstream(ctx, lease.VMNetGateway, caPEM)
	if err != nil {
		return err
	}

	// Step 3: Verify local cluster DNS and mounted upstream config on the guest.
	if err := r.dnsProber.ProbeDNS(ctx); err != nil {
		return fmt.Errorf("verify local cluster DNS: %w", err)
	}

	log.Info("reconciled Cilium policies and CoreDNS upstream lease state", "upstream_sha256", upstreamDigest)
	return nil
}

func (r *Reconciler) applyLeasePolicies(
	ctx context.Context,
	spec *config.ClusterSpec,
	lease transport.LeaseTuple,
	caPEM []byte,
) error {
	denyExternalYAML, err := RenderDenyExternalIngressCCNP(spec, lease)
	if err != nil {
		return fmt.Errorf("render %s CCNP: %w", DenyExternalIngressCCNPName, err)
	}
	if err := r.applier.ApplyManifest(ctx, caPEM, denyExternalYAML); err != nil {
		return fmt.Errorf("apply %s CCNP: %w", DenyExternalIngressCCNPName, err)
	}

	coreDNSEgressYAML, err := RenderCoreDNSEgressCNP(lease.VMNetGateway)
	if err != nil {
		return fmt.Errorf("render %s CNP: %w", CoreDNSEgressCNPName, err)
	}
	if err := r.applier.ApplyManifest(ctx, caPEM, coreDNSEgressYAML); err != nil {
		return fmt.Errorf("apply %s CNP: %w", CoreDNSEgressCNPName, err)
	}
	return nil
}

func (r *Reconciler) reconcileCoreDNSUpstream(
	ctx context.Context,
	vmnetGW netip.Addr,
	caPEM []byte,
) (string, error) {
	upstreamConf := RenderUpstreamDNSConfig(vmnetGW)
	upstreamDigest := UpstreamDNSSHA256(vmnetGW)
	if err := r.applier.PatchConfigMap(
		ctx,
		caPEM,
		KubeSystemNamespace,
		UpstreamDNSConfigMapName,
		map[string]string{UpstreamDNSConfigKey: upstreamConf},
	); err != nil {
		return "", fmt.Errorf("patch %s/%s ConfigMap: %w", KubeSystemNamespace, UpstreamDNSConfigMapName, err)
	}

	if err := r.applier.PatchDeploymentAnnotation(
		ctx,
		caPEM,
		KubeSystemNamespace,
		CoreDNSDeploymentName,
		UpstreamDNSAnnotationKey,
		upstreamDigest,
	); err != nil {
		return "", fmt.Errorf("patch %s/%s annotation: %w", KubeSystemNamespace, CoreDNSDeploymentName, err)
	}

	if err := r.applier.WaitDeploymentReady(ctx, caPEM, KubeSystemNamespace, CoreDNSDeploymentName); err != nil {
		return "", fmt.Errorf("wait for %s/%s rollout: %w", KubeSystemNamespace, CoreDNSDeploymentName, err)
	}
	return upstreamDigest, nil
}

func (r *Reconciler) log() *slog.Logger {
	if r.logger != nil {
		return r.logger
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
