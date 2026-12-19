// Package distro renders k3s CIS configuration, split audit policy, zero-arg
// guest bootstrap/kubeconfig helpers, restricted CoreDNS and storage manifests,
// a hardened stdlib mTLS Kubernetes API client, and the Phase B host bootstrap
// orchestrator for berth.
package distro

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/config"
)

const (
	// K3sConfigPath is the guest k3s server configuration path.
	K3sConfigPath = "/etc/rancher/k3s/config.yaml"
	// PSAConfigPath is the guest Pod Security Admission configuration path.
	PSAConfigPath = "/etc/rancher/k3s/psa-config.yaml"
	// AuditPolicyPath is the guest Kubernetes API audit policy path.
	AuditPolicyPath = "/etc/rancher/k3s/audit-policy.yaml"
	// K3sBinarySHA256Path holds the pinned lowercase SHA-256 of k3s-arm64.
	K3sBinarySHA256Path = "/etc/rancher/k3s/k3s-arm64.sha256"
	// AuditLogDir is the root:berth-audit directory holding the API audit log.
	AuditLogDir = "/var/log/kubernetes"
	// AuditLogPath is the bounded Kubernetes API audit log file path.
	AuditLogPath = "/var/log/kubernetes/audit.log"
	// AuditGroupName is the system group granted read-only audit log access.
	AuditGroupName = "berth-audit"
	// AuditDropInPath is the systemd drop-in creating berth-audit and the audit log.
	AuditDropInPath = "/etc/systemd/system/k3s.service.d/20-berth-audit.conf"

	// BootstrapScriptPath is the zero-argument guest k3s bootstrap helper path.
	BootstrapScriptPath = "/usr/local/libexec/berth-bootstrap-k3s"
	// KubeconfigScriptPath is the zero-argument guest ephemeral kubeconfig generator path.
	KubeconfigScriptPath = "/usr/local/libexec/berth-kubeconfig"

	// OperatorCommonName is the canonical non-system:masters operator client cert CN.
	OperatorCommonName = "berth-operator"
	// OperatorGroup is the canonical operator client cert Organization (Kubernetes group).
	OperatorGroup = "berth:operators"

	// DefaultK8sAPIPort is the guest Kubernetes API server TCP port.
	DefaultK8sAPIPort = 6443
	// DefaultMaxKubeconfigBytes caps stdout accepted from berth-kubeconfig (32 KiB).
	DefaultMaxKubeconfigBytes = 32 * 1024
	// MaxOperatorCertTTL is the hard maximum validity window for minted operator certs.
	MaxOperatorCertTTL = 8 * time.Hour
	// OperatorCertTTLSkew permits bounded clock skew when verifying minted operator certs.
	OperatorCertTTLSkew = 5 * time.Minute
)

type k3sConfigDoc struct {
	WriteKubeconfigMode       string   `yaml:"write-kubeconfig-mode"`
	BindAddress               string   `yaml:"bind-address"`
	AdvertiseAddress          string   `yaml:"advertise-address"`
	NodeIP                    string   `yaml:"node-ip"`
	ClusterCIDR               string   `yaml:"cluster-cidr"`
	ServiceCIDR               string   `yaml:"service-cidr"`
	ClusterDNS                string   `yaml:"cluster-dns"`
	TLSSAN                    []string `yaml:"tls-san"`
	FlannelBackend            string   `yaml:"flannel-backend"`
	DisableNetworkPolicy      bool     `yaml:"disable-network-policy"`
	DisableKubeProxy          bool     `yaml:"disable-kube-proxy"`
	DisableHelmController     bool     `yaml:"disable-helm-controller"`
	Disable                   []string `yaml:"disable"`
	ProtectKernelDefaults     bool     `yaml:"protect-kernel-defaults"`
	SecretsEncryption         bool     `yaml:"secrets-encryption"`
	SecretsEncryptionProvider string   `yaml:"secrets-encryption-provider"`
	KubeAPIServerArg          []string `yaml:"kube-apiserver-arg"`
	KubeControllerManagerArg  []string `yaml:"kube-controller-manager-arg"`
	KubeletArg                []string `yaml:"kubelet-arg"`
}

// RenderK3sConfig renders the deterministic CIS-hardened SQLite /etc/rancher/k3s/config.yaml
// derived strictly from the validated ClusterSpec.
func RenderK3sConfig(spec *config.ClusterSpec) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return "", err
	}
	clusterDNS, err := spec.ClusterDNSIP()
	if err != nil {
		return "", err
	}
	guestIP := guestVPN.String()

	doc := k3sConfigDoc{
		WriteKubeconfigMode:       "0600",
		BindAddress:               guestIP,
		AdvertiseAddress:          guestIP,
		NodeIP:                    guestIP,
		ClusterCIDR:               spec.Kubernetes.PodCIDR,
		ServiceCIDR:               spec.Kubernetes.ServiceCIDR,
		ClusterDNS:                clusterDNS.String(),
		TLSSAN:                    []string{guestIP, "api." + spec.PKI.PrivateDomain},
		FlannelBackend:            "none",
		DisableNetworkPolicy:      true,
		DisableKubeProxy:          true,
		DisableHelmController:     true,
		Disable:                   []string{"traefik", "servicelb", "metrics-server", "coredns", "local-storage"},
		ProtectKernelDefaults:     true,
		SecretsEncryption:         true,
		SecretsEncryptionProvider: "secretbox",
		KubeAPIServerArg: []string{
			"anonymous-auth=false",
			"profiling=false",
			"authorization-mode=Node,RBAC",
			"enable-admission-plugins=NodeRestriction",
			"admission-control-config-file=" + PSAConfigPath,
			"audit-policy-file=" + AuditPolicyPath,
			"audit-log-path=" + AuditLogPath,
			"audit-log-maxage=14",
			"audit-log-maxbackup=10",
			"audit-log-maxsize=20",
		},
		KubeControllerManagerArg: []string{
			"use-service-account-credentials=true",
		},
		KubeletArg: []string{
			"system-reserved=memory=1000Mi,cpu=500m",
			"kube-reserved=memory=512Mi,cpu=500m",
			"eviction-hard=memory.available<750Mi,nodefs.available<15%,nodefs.inodesFree<5%,imagefs.available<15%,imagefs.inodesFree<5%",
			"image-gc-high-threshold=55",
			"image-gc-low-threshold=45",
			"container-log-max-size=10Mi",
			"container-log-max-files=2",
			"pod-max-pids=4096",
		},
	}

	return marshalYAMLDoc(doc)
}

// RenderK3sAuditDropIn renders /etc/systemd/system/k3s.service.d/20-berth-audit.conf,
// preparing the berth-audit system group, 2750 audit log directory, and 0640 audit log
// file before k3s starts.
func RenderK3sAuditDropIn() string {
	return strings.Join([]string{
		"[Service]",
		"ExecStartPre=/bin/sh -ec '/usr/bin/getent group " + AuditGroupName + " >/dev/null || /usr/sbin/groupadd --system " + AuditGroupName + "'",
		"ExecStartPre=/usr/bin/install -d -m 2750 -o root -g " + AuditGroupName + " " + AuditLogDir,
		"ExecStartPre=/bin/sh -ec 'umask 027; touch " + AuditLogPath + "; chown root:" + AuditGroupName + " " + AuditLogPath + "; chmod 0640 " + AuditLogPath + "'",
	}, "\n") + "\n"
}

func marshalYAMLDoc(doc any) (string, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return "", fmt.Errorf("encode YAML document: %w", err)
	}
	if err := enc.Close(); err != nil {
		return "", fmt.Errorf("finalize YAML document: %w", err)
	}
	return buf.String(), nil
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
