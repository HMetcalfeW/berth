package distro

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/transport"
)

const (
	// UpstreamDNSConfigMapName is the berth-owned CoreDNS upstream resolver ConfigMap.
	UpstreamDNSConfigMapName = "berth-upstream-dns"
	// AllowedZonesConfigMapName is the operator-managed CoreDNS allowed zones ConfigMap.
	AllowedZonesConfigMapName = "berth-allowed-zones"
	// UpstreamDNSAnnotationKey triggers a CoreDNS rolling restart on upstream gateway shifts.
	UpstreamDNSAnnotationKey = "berth.io/upstream-dns-sha256"
	// LocalPathNamespace is the namespace hosting local-path-provisioner and helper pods.
	LocalPathNamespace = "kube-system"
	// StaticLocalStorageClassName is the StorageClass backing pre-attached virtio-blk PVs.
	StaticLocalStorageClassName = "berth-local-static"
	// DefaultLocalPathHelperImage is the digest-pinned multi-arch helper image used when
	// ClusterSpec.kubernetes.versions.localPathHelperImage is omitted.
	DefaultLocalPathHelperImage = "docker.io/library/busybox@sha256:650fd573e056b679a5110a70aabeb01e26b76e545ec4b9c70a9523f2dfaf18c6"
)

// UpstreamDNSSHA256 returns the lowercase hex SHA-256 digest of RenderUpstreamDNSConfig(gwIP)
// used in Deployment/coredns's berth.io/upstream-dns-sha256 pod-template annotation.
func UpstreamDNSSHA256(gwIP netip.Addr) string {
	rendered, err := RenderUpstreamDNSConfig(gwIP)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256([]byte(rendered))
	return hex.EncodeToString(sum[:])
}

// RenderUpstreamDNSConfig renders upstream.conf for ConfigMap/berth-upstream-dns.
func RenderUpstreamDNSConfig(gwIP netip.Addr) (string, error) {
	if !gwIP.IsValid() || !gwIP.Is4() || gwIP.IsUnspecified() {
		return "", fmt.Errorf("upstream DNS gateway %q must be a valid non-unspecified IPv4 address", gwIP)
	}
	return "forward . " + gwIP.String() + ":53\n", nil
}

// RenderAllowedZonesConfig renders zones.conf for ConfigMap/berth-allowed-zones,
// emitting explicit zone forward blocks strictly for spec.Network.AllowedUpstreamDNSZones
// or a comment-only file when empty.
func RenderAllowedZonesConfig(spec *config.ClusterSpec) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}
	if len(spec.Network.AllowedUpstreamDNSZones) == 0 {
		return "# No allowed upstream DNS zones configured.\n", nil
	}
	var b strings.Builder
	for i, zone := range spec.Network.AllowedUpstreamDNSZones {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%s:53 {\n    errors\n    cache 30\n    loop\n    import /etc/coredns/upstream/upstream.conf\n}\n", zone)
	}
	return b.String(), nil
}

// RenderCoreDNSManifests renders the complete restricted CoreDNS .10 manifest bundle
// with split directory-mounted berth-upstream-dns and berth-allowed-zones ConfigMaps
// (zero subPath), static api.<privateDomain> hosts pin, NXDOMAIN default drop, and
// PSA restricted securityContext.
func RenderCoreDNSManifests(spec *config.ClusterSpec, gwIP netip.Addr, upstreamSHA string) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}
	if !gwIP.IsValid() || !gwIP.Is4() {
		return "", fmt.Errorf("upstream DNS gateway %q must be a valid IPv4 address", gwIP)
	}
	if upstreamSHA == "" {
		upstreamSHA = UpstreamDNSSHA256(gwIP)
	} else if !isLowerHex64(upstreamSHA) {
		return "", fmt.Errorf("upstreamSHA %q must be 64 lowercase hex characters", upstreamSHA)
	}

	clusterDNS, err := spec.ClusterDNSIP()
	if err != nil {
		return "", err
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return "", err
	}
	upstreamConf, err := RenderUpstreamDNSConfig(gwIP)
	if err != nil {
		return "", err
	}
	zonesConf, err := RenderAllowedZonesConfig(spec)
	if err != nil {
		return "", err
	}

	corefile := renderCorefile(guestVPN.String(), spec.PKI.PrivateDomain)
	coreDNSImage := "registry.k8s.io/coredns/coredns:v" + strings.TrimPrefix(spec.Kubernetes.Versions.CoreDNS, "v")

	docs := []any{
		coreDNSServiceAccount(),
		coreDNSClusterRole(),
		coreDNSClusterRoleBinding(),
		coreDNSService(clusterDNS.String()),
		coreDNSConfigMap(UpstreamDNSConfigMapName, "upstream.conf", upstreamConf),
		coreDNSConfigMap(AllowedZonesConfigMapName, "zones.conf", zonesConf),
		coreDNSConfigMap("coredns", "Corefile", corefile),
		coreDNSDeployment(coreDNSImage, upstreamSHA),
	}
	return joinYAMLDocs(docs)
}

func renderCorefile(guestVPN, privateDomain string) string {
	return fmt.Sprintf(`cluster.local:53 in-addr.arpa:53 ip6.arpa:53 {
    errors
    health {
        lameduck 5s
    }
    ready
    kubernetes cluster.local in-addr.arpa ip6.arpa {
        pods insecure
    }
    cache 30
    loadbalance
}
api.%s:53 {
    errors
    hosts {
        %s api.%s
    }
    cache 30
}
.:53 {
    errors
    prometheus :9153
    reload
    template ANY ANY {
        rcode NXDOMAIN
    }
}
import /etc/coredns/zones/*.conf
`, privateDomain, guestVPN, privateDomain)
}

func coreDNSServiceAccount() map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "ServiceAccount",
		"metadata": map[string]any{
			"name":      "coredns",
			"namespace": "kube-system",
			"labels":    berthManagedLabels(),
		},
	}
}

func coreDNSClusterRole() map[string]any {
	return map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRole",
		"metadata": map[string]any{
			"name":   "system:coredns",
			"labels": berthManagedLabels(),
		},
		"rules": []map[string]any{
			{
				"apiGroups": []string{""},
				"resources": []string{"endpoints", "services", "pods", "namespaces"},
				"verbs":     []string{"list", "watch"},
			},
			{
				"apiGroups": []string{"discovery.k8s.io"},
				"resources": []string{"endpointslices"},
				"verbs":     []string{"list", "watch"},
			},
		},
	}
}

func coreDNSClusterRoleBinding() map[string]any {
	return map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRoleBinding",
		"metadata": map[string]any{
			"name":   "system:coredns",
			"labels": berthManagedLabels(),
		},
		"roleRef": map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "ClusterRole",
			"name":     "system:coredns",
		},
		"subjects": []map[string]any{
			{
				"kind":      "ServiceAccount",
				"name":      "coredns",
				"namespace": "kube-system",
			},
		},
	}
}

func coreDNSService(clusterDNSIP string) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata": map[string]any{
			"name":      "kube-dns",
			"namespace": "kube-system",
			"labels": map[string]string{
				"app.kubernetes.io/managed-by":  "berth",
				"k8s-app":                       "kube-dns",
				"kubernetes.io/cluster-service": "true",
				"kubernetes.io/name":            "CoreDNS",
			},
		},
		"spec": map[string]any{
			"clusterIP": clusterDNSIP,
			"selector":  map[string]string{"k8s-app": "kube-dns"},
			"ports": []map[string]any{
				{"name": "dns", "port": 53, "protocol": "UDP", "targetPort": 53},
				{"name": "dns-tcp", "port": 53, "protocol": "TCP", "targetPort": 53},
				{"name": "metrics", "port": 9153, "protocol": "TCP", "targetPort": 9153},
			},
		},
	}
}

func coreDNSConfigMap(name, key, value string) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":      name,
			"namespace": "kube-system",
			"labels":    berthManagedLabels(),
		},
		"data": map[string]string{
			key: value,
		},
	}
}

func coreDNSDeployment(image, upstreamSHA string) map[string]any {
	return map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      "coredns",
			"namespace": "kube-system",
			"labels": map[string]string{
				"app.kubernetes.io/managed-by": "berth",
				"k8s-app":                      "kube-dns",
			},
		},
		"spec": map[string]any{
			"replicas": 1,
			"strategy": map[string]any{
				"type": "RollingUpdate",
				"rollingUpdate": map[string]any{
					"maxUnavailable": 0,
					"maxSurge":       1,
				},
			},
			"selector": map[string]any{
				"matchLabels": map[string]string{"k8s-app": "kube-dns"},
			},
			"template": map[string]any{
				"metadata": map[string]any{
					"labels": map[string]string{"k8s-app": "kube-dns"},
					"annotations": map[string]string{
						UpstreamDNSAnnotationKey: upstreamSHA,
					},
				},
				"spec": map[string]any{
					"serviceAccountName": "coredns",
					"priorityClassName":  "system-cluster-critical",
					"dnsPolicy":          "Default",
					"securityContext": map[string]any{
						"runAsNonRoot": true,
						"runAsUser":    65532,
						"runAsGroup":   65532,
						"seccompProfile": map[string]string{
							"type": "RuntimeDefault",
						},
						"sysctls": []map[string]string{
							{"name": "net.ipv4.ip_unprivileged_port_start", "value": "53"},
						},
					},
					"containers": []map[string]any{
						{
							"name":            "coredns",
							"image":           image,
							"imagePullPolicy": "IfNotPresent",
							"args":            []string{"-conf", "/etc/coredns/corefile/Corefile"},
							"ports": []map[string]any{
								{"name": "dns", "containerPort": 53, "protocol": "UDP"},
								{"name": "dns-tcp", "containerPort": 53, "protocol": "TCP"},
								{"name": "metrics", "containerPort": 9153, "protocol": "TCP"},
							},
							"resources": map[string]any{
								"limits":   map[string]string{"memory": "170Mi"},
								"requests": map[string]string{"cpu": "50m", "memory": "64Mi"},
							},
							"securityContext": map[string]any{
								"runAsNonRoot":             true,
								"readOnlyRootFilesystem":   true,
								"allowPrivilegeEscalation": false,
								"capabilities": map[string]any{
									"drop": []string{"ALL"},
								},
								"seccompProfile": map[string]string{
									"type": "RuntimeDefault",
								},
							},
							"livenessProbe": map[string]any{
								"httpGet":             map[string]any{"path": "/health", "port": 8080, "scheme": "HTTP"},
								"initialDelaySeconds": 10,
								"periodSeconds":       10,
								"timeoutSeconds":      5,
								"failureThreshold":    5,
							},
							"readinessProbe": map[string]any{
								"httpGet":          map[string]any{"path": "/ready", "port": 8181, "scheme": "HTTP"},
								"periodSeconds":    5,
								"timeoutSeconds":   3,
								"failureThreshold": 3,
							},
							"volumeMounts": []map[string]any{
								{"name": "config-volume", "mountPath": "/etc/coredns/corefile", "readOnly": true},
								{"name": "upstream-dns", "mountPath": "/etc/coredns/upstream", "readOnly": true},
								{"name": "allowed-zones", "mountPath": "/etc/coredns/zones", "readOnly": true},
							},
						},
					},
					"volumes": []map[string]any{
						{"name": "config-volume", "configMap": map[string]any{"name": "coredns"}},
						{"name": "upstream-dns", "configMap": map[string]any{"name": UpstreamDNSConfigMapName}},
						{"name": "allowed-zones", "configMap": map[string]any{"name": AllowedZonesConfigMapName}},
					},
				},
			},
		},
	}
}

// EffectiveLocalPathHelperImage resolves and validates the digest-pinned helperPod
// image for local-path-provisioner.
func EffectiveLocalPathHelperImage(spec *config.ClusterSpec) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	raw := strings.TrimSpace(spec.Kubernetes.Versions.LocalPathHelperImage)
	if raw == "" {
		raw = DefaultLocalPathHelperImage
	}
	norm, err := transport.ValidateOCIDigestRef(raw)
	if err != nil {
		return "", fmt.Errorf("local-path helper image: %w", err)
	}
	return norm, nil
}

// RenderLocalPathManifests renders the local-path-provisioner namespace, RBAC,
// digest-pinned helperPod ConfigMap, Deployment, and default StorageClass.
func RenderLocalPathManifests(spec *config.ClusterSpec) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}
	helperImage, err := EffectiveLocalPathHelperImage(spec)
	if err != nil {
		return "", err
	}

	helperPodYAML, err := marshalYAMLDoc(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name": "helper-pod",
		},
		"spec": map[string]any{
			"automountServiceAccountToken": false,
			"priorityClassName":            "system-node-critical",
			"tolerations": []map[string]any{
				{"key": "node.kubernetes.io/disk-pressure", "operator": "Exists", "effect": "NoSchedule"},
			},
			"containers": []map[string]any{
				{
					"name":            "helper-pod",
					"image":           helperImage,
					"imagePullPolicy": "IfNotPresent",
				},
			},
		},
	})
	if err != nil {
		return "", fmt.Errorf("render local-path helperPod.yaml: %w", err)
	}

	configJSON, err := json.MarshalIndent(map[string]any{
		"nodePathMap": []map[string]any{
			{
				"node":  "DEFAULT_PATH_FOR_NON_LISTED_NODES",
				"paths": []string{"/opt/local-path-provisioner"},
			},
		},
	}, "", "  ")
	if err != nil {
		return "", fmt.Errorf("render local-path config.json: %w", err)
	}

	provisionerImage := "rancher/local-path-provisioner:" + spec.Kubernetes.Versions.LocalPathProvisioner
	docs := []any{
		localPathServiceAccount(),
		localPathRole(),
		localPathClusterRole(),
		localPathRoleBinding(),
		localPathClusterRoleBinding(),
		localPathConfigMap(string(configJSON)+"\n", helperPodYAML),
		localPathDeployment(provisionerImage),
		localPathStorageClass(),
	}
	return joinYAMLDocs(docs)
}

func localPathServiceAccount() map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "ServiceAccount",
		"metadata": map[string]any{
			"name":      "local-path-provisioner-service-account",
			"namespace": LocalPathNamespace,
			"labels":    berthManagedLabels(),
		},
	}
}

func localPathRole() map[string]any {
	return map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "Role",
		"metadata": map[string]any{
			"name":      "local-path-provisioner-role",
			"namespace": LocalPathNamespace,
			"labels":    berthManagedLabels(),
		},
		"rules": []map[string]any{
			{
				"apiGroups": []string{""},
				"resources": []string{"pods"},
				"verbs":     []string{"get", "list", "watch", "create", "patch", "update", "delete"},
			},
		},
	}
}

func localPathClusterRole() map[string]any {
	return map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRole",
		"metadata": map[string]any{
			"name":   "local-path-provisioner-role",
			"labels": berthManagedLabels(),
		},
		"rules": []map[string]any{
			{
				"apiGroups": []string{""},
				"resources": []string{"nodes", "persistentvolumeclaims", "configmaps", "pods", "pods/log"},
				"verbs":     []string{"get", "list", "watch"},
			},
			{
				"apiGroups": []string{""},
				"resources": []string{"persistentvolumes"},
				"verbs":     []string{"get", "list", "watch", "create", "patch", "update", "delete"},
			},
			{
				"apiGroups": []string{""},
				"resources": []string{"events"},
				"verbs":     []string{"create", "patch"},
			},
			{
				"apiGroups": []string{"storage.k8s.io"},
				"resources": []string{"storageclasses"},
				"verbs":     []string{"get", "list", "watch"},
			},
		},
	}
}

func localPathRoleBinding() map[string]any {
	return map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata": map[string]any{
			"name":      "local-path-provisioner-bind",
			"namespace": LocalPathNamespace,
			"labels":    berthManagedLabels(),
		},
		"roleRef": map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "Role",
			"name":     "local-path-provisioner-role",
		},
		"subjects": []map[string]any{
			{
				"kind":      "ServiceAccount",
				"name":      "local-path-provisioner-service-account",
				"namespace": LocalPathNamespace,
			},
		},
	}
}

func localPathClusterRoleBinding() map[string]any {
	return map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRoleBinding",
		"metadata": map[string]any{
			"name":   "local-path-provisioner-bind",
			"labels": berthManagedLabels(),
		},
		"roleRef": map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "ClusterRole",
			"name":     "local-path-provisioner-role",
		},
		"subjects": []map[string]any{
			{
				"kind":      "ServiceAccount",
				"name":      "local-path-provisioner-service-account",
				"namespace": LocalPathNamespace,
			},
		},
	}
}

func localPathConfigMap(configJSON, helperPodYAML string) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":      "local-path-config",
			"namespace": LocalPathNamespace,
			"labels":    berthManagedLabels(),
		},
		"data": map[string]string{
			"config.json":    configJSON,
			"setup":          "#!/bin/sh\nset -eu\nmkdir -m 0777 -p \"$VOL_DIR\"\n",
			"teardown":       "#!/bin/sh\nset -eu\nrm -rf \"$VOL_DIR\"\n",
			"helperPod.yaml": helperPodYAML,
		},
	}
}

func localPathDeployment(image string) map[string]any {
	return map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      "local-path-provisioner",
			"namespace": LocalPathNamespace,
			"labels": map[string]string{
				"app.kubernetes.io/managed-by": "berth",
				"app":                          "local-path-provisioner",
			},
		},
		"spec": map[string]any{
			"replicas": 1,
			"selector": map[string]any{
				"matchLabels": map[string]string{"app": "local-path-provisioner"},
			},
			"template": map[string]any{
				"metadata": map[string]any{
					"labels": map[string]string{"app": "local-path-provisioner"},
				},
				"spec": map[string]any{
					"serviceAccountName": "local-path-provisioner-service-account",
					"securityContext": map[string]any{
						"runAsNonRoot": true,
						"runAsUser":    65534,
						"runAsGroup":   65534,
						"seccompProfile": map[string]string{
							"type": "RuntimeDefault",
						},
					},
					"containers": []map[string]any{
						{
							"name":            "local-path-provisioner",
							"image":           image,
							"imagePullPolicy": "IfNotPresent",
							"command": []string{
								"local-path-provisioner",
								"--debug",
								"start",
								"--config",
								"/etc/config/config.json",
							},
							"env": []map[string]any{
								{
									"name": "POD_NAMESPACE",
									"valueFrom": map[string]any{
										"fieldRef": map[string]string{"fieldPath": "metadata.namespace"},
									},
								},
								{
									"name":  "CONFIG_MOUNT_PATH",
									"value": "/etc/config",
								},
							},
							"securityContext": map[string]any{
								"runAsNonRoot":             true,
								"readOnlyRootFilesystem":   true,
								"allowPrivilegeEscalation": false,
								"capabilities": map[string]any{
									"drop": []string{"ALL"},
								},
								"seccompProfile": map[string]string{
									"type": "RuntimeDefault",
								},
							},
							"volumeMounts": []map[string]any{
								{"name": "config-volume", "mountPath": "/etc/config", "readOnly": true},
							},
						},
					},
					"volumes": []map[string]any{
						{"name": "config-volume", "configMap": map[string]any{"name": "local-path-config"}},
					},
				},
			},
		},
	}
}

func localPathStorageClass() map[string]any {
	return map[string]any{
		"apiVersion": "storage.k8s.io/v1",
		"kind":       "StorageClass",
		"metadata": map[string]any{
			"name":   "local-path",
			"labels": berthManagedLabels(),
			"annotations": map[string]string{
				"storageclass.kubernetes.io/is-default-class": "true",
			},
		},
		"provisioner":       "rancher.io/local-path",
		"volumeBindingMode": "WaitForFirstConsumer",
		"reclaimPolicy":     "Delete",
	}
}

// RenderStaticLocalPVs renders StorageClass/berth-local-static plus one static
// Retain PersistentVolume (berth-vol-<name>) per entry in spec.Kubernetes.LocalVolumes.
func RenderStaticLocalPVs(spec *config.ClusterSpec) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}

	docs := make([]any, 0, 1+len(spec.Kubernetes.LocalVolumes))
	docs = append(docs, map[string]any{
		"apiVersion": "storage.k8s.io/v1",
		"kind":       "StorageClass",
		"metadata": map[string]any{
			"name":   StaticLocalStorageClassName,
			"labels": berthManagedLabels(),
		},
		"provisioner":       "kubernetes.io/no-provisioner",
		"volumeBindingMode": "WaitForFirstConsumer",
		"reclaimPolicy":     "Retain",
	})

	for _, vol := range spec.Kubernetes.LocalVolumes {
		docs = append(docs, map[string]any{
			"apiVersion": "v1",
			"kind":       "PersistentVolume",
			"metadata": map[string]any{
				"name": "berth-vol-" + vol.Name,
				"labels": map[string]string{
					"app.kubernetes.io/managed-by": "berth",
					"berth.io/volume":              vol.Name,
				},
			},
			"spec": map[string]any{
				"capacity": map[string]string{
					"storage": strconv.Itoa(vol.SizeGiB) + "Gi",
				},
				"volumeMode":                    "Filesystem",
				"accessModes":                   []string{"ReadWriteOnce"},
				"persistentVolumeReclaimPolicy": "Retain",
				"storageClassName":              StaticLocalStorageClassName,
				"local": map[string]string{
					"path": config.EffectiveVolumeMountPath(vol),
				},
				"nodeAffinity": map[string]any{
					"required": map[string]any{
						"nodeSelectorTerms": []map[string]any{
							{
								"matchExpressions": []map[string]any{
									{
										"key":      "kubernetes.io/hostname",
										"operator": "In",
										"values":   []string{spec.Metadata.Name},
									},
								},
							},
						},
					},
				},
			},
		})
	}
	return joinYAMLDocs(docs)
}

// RenderNamespaceManifest renders a Namespace YAML document carrying explicit
// Pod Security Admission enforce, warn, and audit labels.
func RenderNamespaceManifest(name, enforce, warn, audit string) (string, error) {
	if err := validatePathSegment("namespace", name); err != nil {
		return "", err
	}
	for label, val := range map[string]string{"enforce": enforce, "warn": warn, "audit": audit} {
		switch val {
		case config.PSALevelPrivileged, config.PSALevelBaseline, config.PSALevelRestricted:
		default:
			return "", fmt.Errorf("namespace %q PSA %s level %q is invalid", name, label, val)
		}
	}
	return marshalYAMLDoc(namespaceDoc(name, enforce, warn, audit))
}

func namespaceDoc(name, enforce, warn, audit string) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata": map[string]any{
			"name": name,
			"labels": map[string]string{
				"app.kubernetes.io/managed-by":               "berth",
				"pod-security.kubernetes.io/enforce":         enforce,
				"pod-security.kubernetes.io/enforce-version": "latest",
				"pod-security.kubernetes.io/warn":            warn,
				"pod-security.kubernetes.io/warn-version":    "latest",
				"pod-security.kubernetes.io/audit":           audit,
				"pod-security.kubernetes.io/audit-version":   "latest",
			},
		},
	}
}

func berthManagedLabels() map[string]string {
	return map[string]string{
		"app.kubernetes.io/managed-by": "berth",
	}
}

func joinYAMLDocs(docs []any) (string, error) {
	var b strings.Builder
	for i, doc := range docs {
		if i > 0 {
			b.WriteString("---\n")
		}
		rendered, err := marshalYAMLDoc(doc)
		if err != nil {
			return "", err
		}
		b.WriteString(rendered)
	}
	return b.String(), nil
}
