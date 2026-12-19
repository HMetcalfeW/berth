package verify

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/cni"
	"berth.io/berth/internal/config"
	"berth.io/berth/internal/distro"
	"berth.io/berth/internal/pki"
	"berth.io/berth/internal/security"
)

const (
	nameVBFQDN   = "Restricted CoreDNS .10 and upstream DNS lease parity"
	nameVBAtRest = "Secrets encryption at rest and API audit policy"
	nameVBAdm    = "PSA configuration, inline-CEL VAPs, and namespace labels"
	nameVBPKI    = "1-Tier offline Edge Root CA and DNS-only server leaves"
)

func (v *Verifier) checkVBFQDN(ctx context.Context) CheckResult {
	spec, _, sshClient, err := v.guestSSHClient()
	if err != nil {
		return failResult(GateVBFQDN, nameVBFQDN, err)
	}
	client, cleanup, err := v.k8sClient(ctx, spec, sshClient)
	if err != nil {
		return failResult(GateVBFQDN, nameVBFQDN, err)
	}
	defer cleanup()

	if err := verifyCoreDNSService(ctx, client, spec); err != nil {
		return failResult(GateVBFQDN, nameVBFQDN, err)
	}
	if err := verifyCoreDNSAllowedZones(ctx, client, spec); err != nil {
		return failResult(GateVBFQDN, nameVBFQDN, err)
	}
	upstreamDigest, err := verifyCoreDNSUpstreamConfigMap(ctx, client)
	if err != nil {
		return failResult(GateVBFQDN, nameVBFQDN, err)
	}
	if err := verifyCoreDNSDeployment(ctx, client, upstreamDigest); err != nil {
		return failResult(GateVBFQDN, nameVBFQDN, err)
	}
	if _, err := sshClient.Run(ctx, nil, "sudo", "-n", guestMaintHelper, "dns-probe"); err != nil {
		return failResult(GateVBFQDN, nameVBFQDN, fmt.Errorf("guest dns-probe failed: %w", err))
	}
	return passResult(GateVBFQDN, nameVBFQDN, "CoreDNS .10 ClusterIP, allowed zones, directory mounts, upstream SHA parity, and dns-probe verified")
}

type k8sServiceDoc struct {
	Spec struct {
		ClusterIP string `json:"clusterIP"`
	} `json:"spec"`
}

func verifyCoreDNSService(ctx context.Context, client distro.K8sApplier, spec *config.ClusterSpec) error {
	wantIP, err := spec.ClusterDNSIP()
	if err != nil {
		return err
	}
	raw, err := client.GetObject(ctx, "/api/v1/namespaces/"+security.NamespaceKubeSystem+"/services/kube-dns")
	if err != nil {
		return fmt.Errorf("get Service kube-system/kube-dns: %w", err)
	}
	var svc k8sServiceDoc
	if err := json.Unmarshal(raw, &svc); err != nil {
		return fmt.Errorf("decode Service kube-system/kube-dns: %w", err)
	}
	if svc.Spec.ClusterIP != wantIP.String() {
		return fmt.Errorf("service kube-system/kube-dns clusterIP=%q, want %s", svc.Spec.ClusterIP, wantIP)
	}
	return nil
}

func verifyCoreDNSAllowedZones(ctx context.Context, client distro.K8sApplier, spec *config.ClusterSpec) error {
	wantZones, err := distro.RenderAllowedZonesConfig(spec)
	if err != nil {
		return err
	}
	apiPath := "/api/v1/namespaces/" + security.NamespaceKubeSystem + "/configmaps/" + distro.AllowedZonesConfigMapName
	raw, err := client.GetObject(ctx, apiPath)
	if err != nil {
		return fmt.Errorf("get ConfigMap kube-system/%s: %w", distro.AllowedZonesConfigMapName, err)
	}
	var cm k8sConfigMapDoc
	if err := json.Unmarshal(raw, &cm); err != nil {
		return fmt.Errorf("decode ConfigMap kube-system/%s: %w", distro.AllowedZonesConfigMapName, err)
	}
	if strings.TrimSpace(cm.Data["zones.conf"]) != strings.TrimSpace(wantZones) {
		return fmt.Errorf("ConfigMap kube-system/%s zones.conf does not match spec.network.allowedUpstreamDNSZones", distro.AllowedZonesConfigMapName)
	}
	return nil
}

func verifyCoreDNSUpstreamConfigMap(ctx context.Context, client distro.K8sApplier) (string, error) {
	apiPath := "/api/v1/namespaces/" + security.NamespaceKubeSystem + "/configmaps/" + distro.UpstreamDNSConfigMapName
	raw, err := client.GetObject(ctx, apiPath)
	if err != nil {
		return "", fmt.Errorf("get ConfigMap kube-system/%s: %w", distro.UpstreamDNSConfigMapName, err)
	}
	var cm k8sConfigMapDoc
	if err := json.Unmarshal(raw, &cm); err != nil {
		return "", fmt.Errorf("decode ConfigMap kube-system/%s: %w", distro.UpstreamDNSConfigMapName, err)
	}
	upstreamConf := cm.Data[cni.UpstreamDNSConfigKey]
	if err := verifyUpstreamDNSConf(upstreamConf); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(upstreamConf))
	return hex.EncodeToString(sum[:]), nil
}

func verifyUpstreamDNSConf(conf string) error {
	trimmed := strings.TrimSpace(conf)
	if !strings.HasPrefix(trimmed, "forward . ") {
		return fmt.Errorf("ConfigMap %s/%s must start with 'forward . <ip>:53'", distro.UpstreamDNSConfigMapName, cni.UpstreamDNSConfigKey)
	}
	target := strings.TrimSpace(strings.TrimPrefix(trimmed, "forward . "))
	ap, err := netip.ParseAddrPort(target)
	if err != nil || !ap.Addr().Is4() || ap.Addr().IsUnspecified() || ap.Port() != 53 {
		return fmt.Errorf("ConfigMap %s/%s has invalid upstream target %q", distro.UpstreamDNSConfigMapName, cni.UpstreamDNSConfigKey, target)
	}
	return nil
}

type k8sCoreDNSDeploymentDoc struct {
	Spec struct {
		Template struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Spec struct {
				Containers []struct {
					Name         string `json:"name"`
					VolumeMounts []struct {
						Name        string `json:"name"`
						MountPath   string `json:"mountPath"`
						SubPath     string `json:"subPath"`
						SubPathExpr string `json:"subPathExpr"`
					} `json:"volumeMounts"`
				} `json:"containers"`
				Volumes []struct {
					Name      string `json:"name"`
					ConfigMap *struct {
						Name string `json:"name"`
					} `json:"configMap"`
				} `json:"volumes"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

func verifyCoreDNSDeployment(ctx context.Context, client distro.K8sApplier, wantUpstreamSHA string) error {
	apiPath := "/apis/apps/v1/namespaces/" + security.NamespaceKubeSystem + "/deployments/" + cni.CoreDNSDeploymentName
	raw, err := client.GetObject(ctx, apiPath)
	if err != nil {
		return fmt.Errorf("get Deployment kube-system/%s: %w", cni.CoreDNSDeploymentName, err)
	}
	var dep k8sCoreDNSDeploymentDoc
	if err := json.Unmarshal(raw, &dep); err != nil {
		return fmt.Errorf("decode Deployment kube-system/%s: %w", cni.CoreDNSDeploymentName, err)
	}
	gotSHA := dep.Spec.Template.Metadata.Annotations[distro.UpstreamDNSAnnotationKey]
	if gotSHA != wantUpstreamSHA {
		return fmt.Errorf("deployment kube-system/%s annotation %s=%q, want %q",
			cni.CoreDNSDeploymentName, distro.UpstreamDNSAnnotationKey, gotSHA, wantUpstreamSHA)
	}

	cmToVol := make(map[string]string, len(dep.Spec.Template.Spec.Volumes))
	for _, vol := range dep.Spec.Template.Spec.Volumes {
		if vol.ConfigMap != nil {
			cmToVol[vol.ConfigMap.Name] = vol.Name
		}
	}
	mountedVols := make(map[string]bool)
	for _, c := range dep.Spec.Template.Spec.Containers {
		for _, m := range c.VolumeMounts {
			if m.SubPath != "" || m.SubPathExpr != "" {
				return fmt.Errorf("deployment kube-system/%s container %q volumeMount %q must not use subPath",
					cni.CoreDNSDeploymentName, c.Name, m.Name)
			}
			mountedVols[m.Name] = true
		}
	}
	for _, cmName := range []string{distro.UpstreamDNSConfigMapName, distro.AllowedZonesConfigMapName} {
		volName, ok := cmToVol[cmName]
		if !ok || !mountedVols[volName] {
			return fmt.Errorf("deployment kube-system/%s missing directory mount for ConfigMap %q",
				cni.CoreDNSDeploymentName, cmName)
		}
	}
	return nil
}

func (v *Verifier) checkVBAtRest(ctx context.Context) CheckResult {
	_, _, sshClient, err := v.guestSSHClient()
	if err != nil {
		return failResult(GateVBAtRest, nameVBAtRest, err)
	}
	sections, err := collectK3sConfigCheck(ctx, sshClient)
	if err != nil {
		return failResult(GateVBAtRest, nameVBAtRest, err)
	}
	if err := verifyK3sAtRestConfig(sections["k3s-config"]); err != nil {
		return failResult(GateVBAtRest, nameVBAtRest, err)
	}
	if err := distro.ValidateAuditPolicy(sections["audit-policy"]); err != nil {
		return failResult(GateVBAtRest, nameVBAtRest, fmt.Errorf("validate %s: %w", distro.AuditPolicyPath, err))
	}
	if err := verifyGNUStatModeOwner(sections["audit-log-stat"], distro.AuditLogPath, "0640", "root", distro.AuditGroupName); err != nil {
		return failResult(GateVBAtRest, nameVBAtRest, err)
	}
	if err := verifyStateDBSecretbox(sections["state-db-secretbox"]); err != nil {
		return failResult(GateVBAtRest, nameVBAtRest, err)
	}
	return passResult(GateVBAtRest, nameVBAtRest, "secretbox at-rest encryption (state.db verified), split zero-body audit policy, and 0640 root:berth-audit audit.log verified")
}

func verifyStateDBSecretbox(section string) error {
	got := strings.TrimSpace(section)
	if got != "secretbox_header_present=yes" {
		if got == "" {
			return errors.New("k3s-config-check output missing state-db-secretbox section")
		}
		return fmt.Errorf("k3s state.db secretbox verification failed: %s (want secretbox_header_present=yes)", got)
	}
	return nil
}

type k3sConfigInspectDoc struct {
	ProtectKernelDefaults     bool     `yaml:"protect-kernel-defaults"`
	SecretsEncryption         bool     `yaml:"secrets-encryption"`
	SecretsEncryptionProvider string   `yaml:"secrets-encryption-provider"`
	KubeAPIServerArg          []string `yaml:"kube-apiserver-arg"`
}

func verifyK3sAtRestConfig(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("k3s config.yaml is empty")
	}
	var cfg k3sConfigInspectDoc
	if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil {
		return fmt.Errorf("decode %s: %w", distro.K3sConfigPath, err)
	}
	if !cfg.SecretsEncryption {
		return errors.New("k3s config.yaml does not enable secrets-encryption: true")
	}
	if cfg.SecretsEncryptionProvider != "secretbox" {
		return fmt.Errorf("k3s config.yaml secrets-encryption-provider=%q, want secretbox", cfg.SecretsEncryptionProvider)
	}
	if !cfg.ProtectKernelDefaults {
		return errors.New("k3s config.yaml does not enable protect-kernel-defaults: true")
	}
	requiredArgs := []string{
		"anonymous-auth=false",
		"audit-policy-file=" + distro.AuditPolicyPath,
		"audit-log-path=" + distro.AuditLogPath,
	}
	for _, want := range requiredArgs {
		if !slices.Contains(cfg.KubeAPIServerArg, want) {
			return fmt.Errorf("k3s config.yaml kube-apiserver-arg missing %q", want)
		}
	}
	psaCount := 0
	for _, arg := range cfg.KubeAPIServerArg {
		if !strings.HasPrefix(arg, "admission-control-config-file=") {
			continue
		}
		psaCount++
		if arg != "admission-control-config-file="+distro.PSAConfigPath {
			return fmt.Errorf("k3s config.yaml has unexpected %q", arg)
		}
	}
	if psaCount != 1 {
		return fmt.Errorf("k3s config.yaml must configure exactly 1 admission-control-config-file=%s, found %d",
			distro.PSAConfigPath, psaCount)
	}
	return nil
}

func (v *Verifier) checkVBAdm(ctx context.Context) CheckResult {
	spec, _, sshClient, err := v.guestSSHClient()
	if err != nil {
		return failResult(GateVBAdm, nameVBAdm, err)
	}
	sections, err := collectK3sConfigCheck(ctx, sshClient)
	if err != nil {
		return failResult(GateVBAdm, nameVBAdm, err)
	}
	if err := verifyPSAConfigYAML(sections["psa-config"]); err != nil {
		return failResult(GateVBAdm, nameVBAdm, err)
	}

	client, cleanup, err := v.k8sClient(ctx, spec, sshClient)
	if err != nil {
		return failResult(GateVBAdm, nameVBAdm, err)
	}
	defer cleanup()

	for _, name := range []string{security.ServiceExposurePolicyName, security.PolicyLockPolicyName} {
		if err := verifyAdmissionPolicyPair(ctx, client, name); err != nil {
			return failResult(GateVBAdm, nameVBAdm, err)
		}
	}
	plan, err := security.PlanNamespacePSA(spec)
	if err != nil {
		return failResult(GateVBAdm, nameVBAdm, err)
	}
	for _, entry := range plan {
		if err := verifyNamespacePSALabels(ctx, client, entry.Namespace, entry.Enforce, entry.Warn, entry.Audit); err != nil {
			return failResult(GateVBAdm, nameVBAdm, err)
		}
	}
	return passResult(GateVBAdm, nameVBAdm, fmt.Sprintf("PSA restricted defaults, 2 inline-CEL VAP pairs, and %d namespace PSA labels verified", len(plan)))
}

type psaConfigInspectDoc struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Plugins    []struct {
		Name          string `yaml:"name"`
		Configuration struct {
			Defaults struct {
				Enforce string `yaml:"enforce"`
				Warn    string `yaml:"warn"`
				Audit   string `yaml:"audit"`
			} `yaml:"defaults"`
			Exemptions struct {
				Usernames      []string `yaml:"usernames"`
				RuntimeClasses []string `yaml:"runtimeClasses"`
				Namespaces     []string `yaml:"namespaces"`
			} `yaml:"exemptions"`
		} `yaml:"configuration"`
	} `yaml:"plugins"`
}

func verifyPSAConfigYAML(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("psa-config.yaml is empty")
	}
	var doc psaConfigInspectDoc
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return fmt.Errorf("decode %s: %w", security.PSAConfigPath, err)
	}
	if doc.APIVersion != "apiserver.config.k8s.io/v1" || doc.Kind != "AdmissionConfiguration" {
		return fmt.Errorf("%s must be apiserver.config.k8s.io/v1 AdmissionConfiguration", security.PSAConfigPath)
	}
	for _, plugin := range doc.Plugins {
		if plugin.Name != "PodSecurity" {
			continue
		}
		defs := plugin.Configuration.Defaults
		if defs.Enforce != config.PSALevelRestricted || defs.Warn != config.PSALevelRestricted || defs.Audit != config.PSALevelRestricted {
			return fmt.Errorf("%s defaults must be restricted/restricted/restricted, got %s/%s/%s",
				security.PSAConfigPath, defs.Enforce, defs.Warn, defs.Audit)
		}
		ex := plugin.Configuration.Exemptions
		if len(ex.Namespaces) != 0 || len(ex.Usernames) != 0 || len(ex.RuntimeClasses) != 0 {
			return fmt.Errorf("%s must have zero exemptions (namespaces=%d usernames=%d runtimeClasses=%d)",
				security.PSAConfigPath, len(ex.Namespaces), len(ex.Usernames), len(ex.RuntimeClasses))
		}
		return nil
	}
	return fmt.Errorf("%s missing PodSecurity plugin configuration", security.PSAConfigPath)
}

type k8sVAPDoc struct {
	Spec struct {
		FailurePolicy string `json:"failurePolicy"`
		ParamKind     any    `json:"paramKind"`
		Validations   []any  `json:"validations"`
	} `json:"spec"`
}

type k8sVAPBindingDoc struct {
	Spec struct {
		PolicyName        string   `json:"policyName"`
		ParamRef          any      `json:"paramRef"`
		ValidationActions []string `json:"validationActions"`
	} `json:"spec"`
}

func verifyAdmissionPolicyPair(ctx context.Context, client distro.K8sApplier, name string) error {
	vapRaw, err := client.GetObject(ctx, "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/"+name)
	if err != nil {
		return fmt.Errorf("get ValidatingAdmissionPolicy/%s: %w", name, err)
	}
	var vap k8sVAPDoc
	if err := json.Unmarshal(vapRaw, &vap); err != nil {
		return fmt.Errorf("decode ValidatingAdmissionPolicy/%s: %w", name, err)
	}
	if vap.Spec.FailurePolicy != "Fail" {
		return fmt.Errorf("ValidatingAdmissionPolicy/%s failurePolicy=%q, want Fail", name, vap.Spec.FailurePolicy)
	}
	if vap.Spec.ParamKind != nil {
		return fmt.Errorf("ValidatingAdmissionPolicy/%s must be inline-CEL with no paramKind", name)
	}
	if len(vap.Spec.Validations) == 0 {
		return fmt.Errorf("ValidatingAdmissionPolicy/%s defines zero validations", name)
	}

	bindRaw, err := client.GetObject(ctx, "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/"+name)
	if err != nil {
		return fmt.Errorf("get ValidatingAdmissionPolicyBinding/%s: %w", name, err)
	}
	var bind k8sVAPBindingDoc
	if err := json.Unmarshal(bindRaw, &bind); err != nil {
		return fmt.Errorf("decode ValidatingAdmissionPolicyBinding/%s: %w", name, err)
	}
	if bind.Spec.PolicyName != name {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding/%s policyName=%q, want %q", name, bind.Spec.PolicyName, name)
	}
	if bind.Spec.ParamRef != nil {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding/%s must not reference paramRef", name)
	}
	if !slices.Equal(bind.Spec.ValidationActions, []string{"Deny"}) {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding/%s validationActions=%v, want [Deny]", name, bind.Spec.ValidationActions)
	}
	return nil
}

type k8sNamespaceDoc struct {
	Metadata struct {
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
}

func verifyNamespacePSALabels(ctx context.Context, client distro.K8sApplier, namespace, enforce, warn, audit string) error {
	raw, err := client.GetObject(ctx, "/api/v1/namespaces/"+namespace)
	if err != nil {
		return fmt.Errorf("get Namespace/%s: %w", namespace, err)
	}
	var ns k8sNamespaceDoc
	if err := json.Unmarshal(raw, &ns); err != nil {
		return fmt.Errorf("decode Namespace/%s: %w", namespace, err)
	}
	checks := []struct {
		key  string
		want string
	}{
		{key: security.PSALabelEnforce, want: enforce},
		{key: security.PSALabelWarn, want: warn},
		{key: security.PSALabelAudit, want: audit},
	}
	for _, c := range checks {
		if got := ns.Metadata.Labels[c.key]; got != c.want {
			return fmt.Errorf("namespace/%s label %s=%q, want %q", namespace, c.key, got, c.want)
		}
	}
	return nil
}

func (v *Verifier) checkVBPKI(ctx context.Context) CheckResult {
	p := v.transportPaths()
	spec, err := v.loadClusterSpec(p.ClusterSpec)
	if err != nil {
		return failResult(GateVBPKI, nameVBPKI, err)
	}
	tlsServices := exposedTLSServices(spec.Network.ExposedServices)
	caPath := filepath.Join(v.pkiDir(), pki.CACertFilename)
	caPEM, err := v.readFile(caPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && len(tlsServices) == 0 {
			return skipResult(GateVBPKI, nameVBPKI, "edge PKI not initialized ("+caPath+" absent) and no exposed services require TLS")
		}
		return failResult(GateVBPKI, nameVBPKI, fmt.Errorf("read edge Root CA %q: %w", caPath, err))
	}
	now := v.now()
	if err := pki.VerifyRootCA(spec, caPEM, now); err != nil {
		return failResult(GateVBPKI, nameVBPKI, fmt.Errorf("verify edge Root CA: %w", err))
	}

	var k8sClient distro.K8sApplier
	var cleanup func()
	defer func() {
		if cleanup != nil {
			cleanup()
		}
	}()

	for i := range tlsServices {
		svc := &tlsServices[i]
		liveLeafPEM, err := v.loadLiveServiceLeafPEM(ctx, spec, svc, &k8sClient, &cleanup)
		if err != nil {
			return failResult(GateVBPKI, nameVBPKI, err)
		}
		if err := pki.VerifyServerLeaf(spec, caPEM, liveLeafPEM, svc.DNSName, now); err != nil {
			return failResult(GateVBPKI, nameVBPKI, fmt.Errorf("verify live TLS Secret leaf cert for %s (%s): %w", svc.Name, svc.DNSName, err))
		}
		leafPath := filepath.Join(v.pkiDir(), svc.Name+".crt")
		diskLeafPEM, diskErr := v.readFile(leafPath)
		if diskErr != nil {
			if !errors.Is(diskErr, os.ErrNotExist) {
				return failResult(GateVBPKI, nameVBPKI, fmt.Errorf("read disk leaf certificate %q: %w", leafPath, diskErr))
			}
			continue
		}
		if err := pki.VerifyServerLeaf(spec, caPEM, diskLeafPEM, svc.DNSName, now); err != nil {
			return failResult(GateVBPKI, nameVBPKI, fmt.Errorf("verify disk leaf cert %q for %s (%s): %w", leafPath, svc.Name, svc.DNSName, err))
		}
	}
	return passResult(GateVBPKI, nameVBPKI, fmt.Sprintf("edge Root CA and %d live DNS-only server leaf certificates verified", len(tlsServices)))
}

func exposedTLSServices(svcs []config.ExposedServiceSpec) []config.ExposedServiceSpec {
	var out []config.ExposedServiceSpec
	for i := range svcs {
		if svcs[i].TLSSecretRef != "" {
			out = append(out, svcs[i])
		}
	}
	return out
}

type k8sTLSSecretDoc struct {
	Type string            `json:"type"`
	Data map[string]string `json:"data"`
}

func (v *Verifier) loadLiveServiceLeafPEM(
	ctx context.Context,
	spec *config.ClusterSpec,
	svc *config.ExposedServiceSpec,
	clientSlot *distro.K8sApplier,
	cleanupSlot *func(),
) ([]byte, error) {
	if *clientSlot == nil {
		_, _, sshClient, sshErr := v.guestSSHClient()
		if sshErr != nil {
			return nil, fmt.Errorf("load TLS Secret %s/%s: %w", svc.BackendNamespace, svc.TLSSecretRef, sshErr)
		}
		c, cl, k8sErr := v.k8sClient(ctx, spec, sshClient)
		if k8sErr != nil {
			return nil, fmt.Errorf("load TLS Secret %s/%s: %w", svc.BackendNamespace, svc.TLSSecretRef, k8sErr)
		}
		*clientSlot = c
		*cleanupSlot = cl
	}
	apiPath := "/api/v1/namespaces/" + svc.BackendNamespace + "/secrets/" + svc.TLSSecretRef
	raw, err := (*clientSlot).GetObject(ctx, apiPath)
	if err != nil {
		return nil, fmt.Errorf("get TLS Secret %s/%s: %w", svc.BackendNamespace, svc.TLSSecretRef, err)
	}
	var sec k8sTLSSecretDoc
	if err := json.Unmarshal(raw, &sec); err != nil {
		return nil, fmt.Errorf("decode TLS Secret %s/%s: %w", svc.BackendNamespace, svc.TLSSecretRef, err)
	}
	if sec.Type != "kubernetes.io/tls" {
		return nil, fmt.Errorf("secret %s/%s type=%q, want kubernetes.io/tls", svc.BackendNamespace, svc.TLSSecretRef, sec.Type)
	}
	crtB64 := strings.TrimSpace(sec.Data["tls.crt"])
	if crtB64 == "" {
		return nil, fmt.Errorf("TLS Secret %s/%s missing tls.crt data", svc.BackendNamespace, svc.TLSSecretRef)
	}
	decoded, err := base64.StdEncoding.DecodeString(crtB64)
	if err != nil {
		return nil, fmt.Errorf("decode TLS Secret %s/%s tls.crt: %w", svc.BackendNamespace, svc.TLSSecretRef, err)
	}
	return decoded, nil
}
