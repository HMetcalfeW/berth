// Package cni renders Cilium eBPF Helm values, LB-IPAM pools, clusterwide and
// namespaced network policies, and implements the live Kubernetes lease reconciler.
package cni

import (
	"bytes"
	"errors"
	"fmt"

	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/config"
)

const (
	ciliumK8sServicePort     = "6443"
	ciliumWireGuardDevice    = "wg0"
	ciliumAllowLocalhostAuto = "auto"
	ciliumIPAMModeKubernetes = "kubernetes"
	ciliumRoutingModeNative  = "native"
	ciliumDNSRejectNameError = "nameError"
	yamlIndentSpaces         = 2
)

// ciliumValues models the Cilium v1.20.5 Helm values contract for berth.
type ciliumValues struct {
	Operator              ciliumOperatorValues    `yaml:"operator"`
	ExtraConfig           ciliumExtraConfigValues `yaml:"extraConfig"`
	Envoy                 ciliumEnabledToggle     `yaml:"envoy"`
	L7Proxy               bool                    `yaml:"l7Proxy"`
	IPAM                  ciliumIPAMValues        `yaml:"ipam"`
	RoutingMode           string                  `yaml:"routingMode"`
	AutoDirectNodeRoutes  bool                    `yaml:"autoDirectNodeRoutes"`
	IPv4NativeRoutingCIDR string                  `yaml:"ipv4NativeRoutingCIDR"`
	MTU                   int                     `yaml:"MTU"`
	KubeProxyReplacement  bool                    `yaml:"kubeProxyReplacement"`
	K8sServiceHost        string                  `yaml:"k8sServiceHost"`
	K8sServicePort        string                  `yaml:"k8sServicePort"`
	Devices               []string                `yaml:"devices"`
	EnableIPv4Masquerade  bool                    `yaml:"enableIPv4Masquerade"`
	BPF                   ciliumBPFValues         `yaml:"bpf"`
	SocketLB              ciliumSocketLBValues    `yaml:"socketLB"`
	L2Announcements       ciliumEnabledToggle     `yaml:"l2announcements"`
	BGPControlPlane       ciliumEnabledToggle     `yaml:"bgpControlPlane"`
	Encryption            ciliumEnabledToggle     `yaml:"encryption"`
	DNSProxy              ciliumDNSProxyValues    `yaml:"dnsProxy"`
	TLS                   ciliumTLSValues         `yaml:"tls"`
	Hubble                ciliumHubbleValues      `yaml:"hubble"`
}

type ciliumOperatorValues struct {
	Replicas    int  `yaml:"replicas"`
	HostNetwork bool `yaml:"hostNetwork"`
}

type ciliumExtraConfigValues struct {
	AllowLocalhost string `yaml:"allow-localhost"`
}

type ciliumEnabledToggle struct {
	Enabled bool `yaml:"enabled"`
}

type ciliumIPAMValues struct {
	Mode string `yaml:"mode"`
}

type ciliumBPFValues struct {
	Masquerade          bool `yaml:"masquerade"`
	HostLegacyRouting   bool `yaml:"hostLegacyRouting"`
	LBExternalClusterIP bool `yaml:"lbExternalClusterIP"`
}

type ciliumSocketLBValues struct {
	HostNamespaceOnly bool `yaml:"hostNamespaceOnly"`
}

type ciliumDNSProxyValues struct {
	EnableTransparentMode bool   `yaml:"enableTransparentMode"`
	DNSRejectResponseCode string `yaml:"dnsRejectResponseCode"`
}

type ciliumTLSValues struct {
	SecretSync ciliumEnabledToggle `yaml:"secretSync"`
}

type ciliumHubbleValues struct {
	Enabled bool                `yaml:"enabled"`
	Relay   ciliumEnabledToggle `yaml:"relay"`
}

// RenderCiliumValues renders the pinned Cilium v1.20.5 eBPF Helm values YAML
// derived from a validated ClusterSpec.
func RenderCiliumValues(spec *config.ClusterSpec) ([]byte, error) {
	if spec == nil {
		return nil, errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("invalid cluster spec: %w", err)
	}
	guestVPNIP, err := spec.GuestVPNIP()
	if err != nil {
		return nil, fmt.Errorf("resolve guest VPN IP: %w", err)
	}

	vals := ciliumValues{
		Operator: ciliumOperatorValues{
			Replicas:    1,
			HostNetwork: true,
		},
		ExtraConfig: ciliumExtraConfigValues{
			AllowLocalhost: ciliumAllowLocalhostAuto,
		},
		Envoy: ciliumEnabledToggle{
			Enabled: false,
		},
		L7Proxy: true,
		IPAM: ciliumIPAMValues{
			Mode: ciliumIPAMModeKubernetes,
		},
		RoutingMode:           ciliumRoutingModeNative,
		AutoDirectNodeRoutes:  false,
		IPv4NativeRoutingCIDR: spec.Kubernetes.PodCIDR,
		MTU:                   spec.WireGuardMTU(),
		KubeProxyReplacement:  true,
		K8sServiceHost:        guestVPNIP.String(),
		K8sServicePort:        ciliumK8sServicePort,
		Devices:               []string{ciliumWireGuardDevice},
		EnableIPv4Masquerade:  true,
		BPF: ciliumBPFValues{
			Masquerade:          false,
			HostLegacyRouting:   true,
			LBExternalClusterIP: false,
		},
		SocketLB: ciliumSocketLBValues{
			HostNamespaceOnly: spec.Network.CNI.SocketLBHostNamespaceOnly,
		},
		L2Announcements: ciliumEnabledToggle{
			Enabled: false,
		},
		BGPControlPlane: ciliumEnabledToggle{
			Enabled: false,
		},
		Encryption: ciliumEnabledToggle{
			Enabled: false,
		},
		DNSProxy: ciliumDNSProxyValues{
			EnableTransparentMode: true,
			DNSRejectResponseCode: ciliumDNSRejectNameError,
		},
		TLS: ciliumTLSValues{
			SecretSync: ciliumEnabledToggle{
				Enabled: false,
			},
		},
		Hubble: ciliumHubbleValues{
			Enabled: true,
			Relay: ciliumEnabledToggle{
				Enabled: false,
			},
		},
	}

	return encodeYAMLDocument(vals)
}

func encodeYAMLDocument(doc any) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(yamlIndentSpaces)
	if err := enc.Encode(doc); err != nil {
		_ = enc.Close()
		return nil, fmt.Errorf("encode YAML document: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("finalize YAML document: %w", err)
	}
	return buf.Bytes(), nil
}
