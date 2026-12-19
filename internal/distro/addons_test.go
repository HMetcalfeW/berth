package distro

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/config"
)

func decodeAllYAMLDocs(t *testing.T, raw string) []map[string]any {
	t.Helper()
	dec := yaml.NewDecoder(bytes.NewReader([]byte(raw)))
	var docs []map[string]any
	for {
		var m map[string]any
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		if len(m) > 0 {
			docs = append(docs, m)
		}
	}
	return docs
}

func findDocByKindAndName(t *testing.T, docs []map[string]any, kind, name string) map[string]any {
	t.Helper()
	for _, d := range docs {
		meta, _ := d["metadata"].(map[string]any)
		if d["kind"] == kind && meta["name"] == name {
			return d
		}
	}
	t.Fatalf("document %s/%s not found", kind, name)
	return nil
}

func TestRenderCoreDNSManifests(t *testing.T) {
	t.Parallel()

	gwIP := netip.MustParseAddr("192.168.64.1")

	t.Run("empty allowed zones emits comment-only zones.conf and NXDOMAIN default drop", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)
		raw, err := RenderCoreDNSManifests(spec, gwIP, "")
		require.NoError(t, err)
		assert.NotContains(t, raw, "subPath", "CoreDNS must mount ConfigMaps as directories with zero subPath")

		docs := decodeAllYAMLDocs(t, raw)
		require.Len(t, docs, 8)

		// Service/kube-dns pinned to .10 of ServiceCIDR.
		svc := findDocByKindAndName(t, docs, "Service", "kube-dns")
		svcSpec := svc["spec"].(map[string]any)
		assert.Equal(t, "10.43.0.10", svcSpec["clusterIP"])
		assert.Len(t, svcSpec["ports"], 3)

		// ConfigMap/berth-upstream-dns points to <gwIP>:53.
		upCM := findDocByKindAndName(t, docs, "ConfigMap", UpstreamDNSConfigMapName)
		upData := upCM["data"].(map[string]any)
		assert.Contains(t, upData["upstream.conf"], "forward . 192.168.64.1:53")

		// ConfigMap/berth-allowed-zones is comment-only when empty.
		zonesCM := findDocByKindAndName(t, docs, "ConfigMap", AllowedZonesConfigMapName)
		zonesData := zonesCM["data"].(map[string]any)
		zonesConf := zonesData["zones.conf"].(string)
		assert.True(t, strings.HasPrefix(zonesConf, "#"))
		assert.NotContains(t, zonesConf, "forward")
		assert.NotContains(t, zonesConf, "import")

		// ConfigMap/coredns splits cluster.local, api.<privateDomain>, and .:53 into
		// separate server blocks so template ANY ANY NXDOMAIN never shadows kubernetes or hosts.
		coreCM := findDocByKindAndName(t, docs, "ConfigMap", "coredns")
		corefile := coreCM["data"].(map[string]any)["Corefile"].(string)
		blocks := parseCorefileServerBlocks(t, corefile)
		require.Contains(t, blocks, "cluster.local:53 in-addr.arpa:53 ip6.arpa:53")
		require.Contains(t, blocks, "api.cluster.internal:53")
		require.Contains(t, blocks, ".:53")

		clusterBlock := blocks["cluster.local:53 in-addr.arpa:53 ip6.arpa:53"]
		assert.Contains(t, clusterBlock, "health")
		assert.Contains(t, clusterBlock, "ready")
		assert.Contains(t, clusterBlock, "kubernetes cluster.local in-addr.arpa ip6.arpa")
		assert.NotContains(t, clusterBlock, "fallthrough")
		assert.NotContains(t, clusterBlock, "template")

		apiBlock := blocks["api.cluster.internal:53"]
		assert.Contains(t, apiBlock, "10.99.0.1 api.cluster.internal")
		assert.NotContains(t, apiBlock, "template")

		rootBlock := blocks[".:53"]
		assert.NotContains(t, rootBlock, "health")
		assert.NotContains(t, rootBlock, "ready")
		assert.Contains(t, rootBlock, "prometheus :9153")
		assert.Contains(t, rootBlock, "reload")
		assert.Contains(t, rootBlock, "template ANY ANY")
		assert.Contains(t, rootBlock, "rcode NXDOMAIN")
		assert.NotContains(t, rootBlock, "kubernetes")
		assert.NotContains(t, rootBlock, "hosts")

		assert.Contains(t, corefile, "\nimport /etc/coredns/zones/*.conf\n")

		// Deployment/coredns carries annotation SHA, directory mounts, and PSA restricted securityContext.
		dep := findDocByKindAndName(t, docs, "Deployment", "coredns")
		tpl := dep["spec"].(map[string]any)["template"].(map[string]any)
		anns := tpl["metadata"].(map[string]any)["annotations"].(map[string]any)
		assert.Equal(t, UpstreamDNSSHA256(gwIP), anns[UpstreamDNSAnnotationKey])

		podSpec := tpl["spec"].(map[string]any)
		containers := podSpec["containers"].([]any)
		require.Len(t, containers, 1)
		ctr := containers[0].(map[string]any)
		assert.Equal(t, "registry.k8s.io/coredns/coredns:v1.12.1", ctr["image"])
		sc := ctr["securityContext"].(map[string]any)
		assert.Equal(t, true, sc["runAsNonRoot"])
		assert.Equal(t, true, sc["readOnlyRootFilesystem"])
		assert.Equal(t, false, sc["allowPrivilegeEscalation"])
		assert.Equal(t, []any{"ALL"}, sc["capabilities"].(map[string]any)["drop"])
		assert.Equal(t, "RuntimeDefault", sc["seccompProfile"].(map[string]any)["type"])

		mounts := ctr["volumeMounts"].([]any)
		require.Len(t, mounts, 3)
		for _, m := range mounts {
			mountMap := m.(map[string]any)
			assert.NotContains(t, mountMap, "subPath")
			assert.Equal(t, true, mountMap["readOnly"])
		}
	})

	t.Run("non-empty allowed zones emits explicit zone blocks and honors custom upstreamSHA", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)
		spec.Network.AllowedUpstreamDNSZones = []string{"example.org", "cdn.example.net"}
		require.NoError(t, spec.Validate())

		customSHA := strings.Repeat("b", 64)
		raw, err := RenderCoreDNSManifests(spec, gwIP, customSHA)
		require.NoError(t, err)

		docs := decodeAllYAMLDocs(t, raw)
		zonesCM := findDocByKindAndName(t, docs, "ConfigMap", AllowedZonesConfigMapName)
		zonesConf := zonesCM["data"].(map[string]any)["zones.conf"].(string)
		assert.Contains(t, zonesConf, "example.org:53 {")
		assert.Contains(t, zonesConf, "cdn.example.net:53 {")
		assert.Contains(t, zonesConf, "import /etc/coredns/upstream/upstream.conf")

		dep := findDocByKindAndName(t, docs, "Deployment", "coredns")
		anns := dep["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["annotations"].(map[string]any)
		assert.Equal(t, customSHA, anns[UpstreamDNSAnnotationKey])
	})

	t.Run("rejects invalid inputs", func(t *testing.T) {
		t.Parallel()
		badSpec := config.DefaultSpec()
		badSpec.PKI.PrivateDomain = "cluster.local"

		_, err := RenderCoreDNSManifests(nil, gwIP, "")
		require.Error(t, err)
		_, err = RenderCoreDNSManifests(&badSpec, gwIP, "")
		require.Error(t, err)
		_, err = RenderCoreDNSManifests(testClusterSpec(t), netip.Addr{}, "")
		require.Error(t, err)
		_, err = RenderCoreDNSManifests(testClusterSpec(t), netip.MustParseAddr("::1"), "")
		require.Error(t, err)
		_, err = RenderCoreDNSManifests(testClusterSpec(t), gwIP, "bad-sha")
		require.Error(t, err)
		_, err = RenderUpstreamDNSConfig(netip.Addr{})
		require.Error(t, err)
		_, err = RenderUpstreamDNSConfig(netip.MustParseAddr("0.0.0.0"))
		require.Error(t, err)
		assert.Empty(t, UpstreamDNSSHA256(netip.Addr{}))
		_, err = RenderAllowedZonesConfig(nil)
		require.Error(t, err)
		_, err = RenderAllowedZonesConfig(&badSpec)
		require.Error(t, err)
	})
}

func TestRenderLocalPathManifests(t *testing.T) {
	t.Parallel()

	t.Run("consolidates local-path-provisioner into kube-system with default digest-pinned helper image", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)
		raw, err := RenderLocalPathManifests(spec)
		require.NoError(t, err)
		assert.NotContains(t, raw, "local-path-storage")

		docs := decodeAllYAMLDocs(t, raw)
		require.Len(t, docs, 8)
		for _, d := range docs {
			assert.NotEqual(t, "Namespace", d["kind"], "local-path-provisioner must not create a separate privileged namespace")
			meta := d["metadata"].(map[string]any)
			if ns, hasNS := meta["namespace"]; hasNS {
				assert.Equal(t, "kube-system", ns)
			}
		}

		cm := findDocByKindAndName(t, docs, "ConfigMap", "local-path-config")
		helperRaw := cm["data"].(map[string]any)["helperPod.yaml"].(string)
		var helperPod map[string]any
		require.NoError(t, yaml.Unmarshal([]byte(helperRaw), &helperPod))
		helperSpec := helperPod["spec"].(map[string]any)
		assert.Equal(t, false, helperSpec["automountServiceAccountToken"])
		helperCtrs := helperSpec["containers"].([]any)
		require.Len(t, helperCtrs, 1)
		assert.Equal(t, DefaultLocalPathHelperImage, helperCtrs[0].(map[string]any)["image"])

		dep := findDocByKindAndName(t, docs, "Deployment", "local-path-provisioner")
		ctr := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
		assert.Equal(t, "rancher/local-path-provisioner:"+config.DefaultLocalPathVersion, ctr["image"])

		sc := findDocByKindAndName(t, docs, "StorageClass", "local-path")
		anns := sc["metadata"].(map[string]any)["annotations"].(map[string]any)
		assert.Equal(t, "true", anns["storageclass.kubernetes.io/is-default-class"])
		assert.Equal(t, "rancher.io/local-path", sc["provisioner"])
	})

	t.Run("honors explicit digest-pinned LocalPathHelperImage", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)
		pinned := "ghcr.io/example/helper@sha256:" + strings.Repeat("1", 64)
		spec.Kubernetes.Versions.LocalPathHelperImage = pinned
		require.NoError(t, spec.Validate())

		gotHelper, err := EffectiveLocalPathHelperImage(spec)
		require.NoError(t, err)
		assert.Equal(t, pinned, gotHelper)

		raw, err := RenderLocalPathManifests(spec)
		require.NoError(t, err)
		assert.Contains(t, raw, pinned)
	})

	t.Run("rejects invalid specs and unpinned helper image", func(t *testing.T) {
		t.Parallel()
		badSpec := config.DefaultSpec()
		badSpec.Kubernetes.Versions.LocalPathHelperImage = "busybox:latest"

		_, err := EffectiveLocalPathHelperImage(nil)
		require.Error(t, err)
		_, err = EffectiveLocalPathHelperImage(&badSpec)
		require.Error(t, err)
		_, err = RenderLocalPathManifests(nil)
		require.Error(t, err)
		_, err = RenderLocalPathManifests(&badSpec)
		require.Error(t, err)
	})
}

func TestRenderStaticLocalPVs(t *testing.T) {
	t.Parallel()

	t.Run("zero volumes renders only berth-local-static StorageClass", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)
		raw, err := RenderStaticLocalPVs(spec)
		require.NoError(t, err)

		docs := decodeAllYAMLDocs(t, raw)
		require.Len(t, docs, 1)
		sc := findDocByKindAndName(t, docs, "StorageClass", StaticLocalStorageClassName)
		assert.Equal(t, "kubernetes.io/no-provisioner", sc["provisioner"])
		assert.Equal(t, "WaitForFirstConsumer", sc["volumeBindingMode"])
		assert.Equal(t, "Retain", sc["reclaimPolicy"])
	})

	t.Run("renders one Retain local PV per configured LocalVolume with nodeAffinity", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)
		spec.Metadata.Name = "mini-node"
		spec.Kubernetes.LocalVolumes = []config.LocalVolumeSpec{
			{Name: "data", SizeGiB: 40},
			{Name: "cache", SizeGiB: 16, MountPath: "/var/lib/berth/volumes/cache/sub"},
		}
		spec.ApplyDefaults()
		require.NoError(t, spec.Validate())

		raw, err := RenderStaticLocalPVs(spec)
		require.NoError(t, err)

		docs := decodeAllYAMLDocs(t, raw)
		require.Len(t, docs, 3)

		pvData := findDocByKindAndName(t, docs, "PersistentVolume", "berth-vol-data")
		pvDataSpec := pvData["spec"].(map[string]any)
		assert.Equal(t, "40Gi", pvDataSpec["capacity"].(map[string]any)["storage"])
		assert.Equal(t, "Retain", pvDataSpec["persistentVolumeReclaimPolicy"])
		assert.Equal(t, StaticLocalStorageClassName, pvDataSpec["storageClassName"])
		assert.Equal(t, "/var/lib/berth/volumes/data", pvDataSpec["local"].(map[string]any)["path"])
		terms := pvDataSpec["nodeAffinity"].(map[string]any)["required"].(map[string]any)["nodeSelectorTerms"].([]any)
		expr := terms[0].(map[string]any)["matchExpressions"].([]any)[0].(map[string]any)
		assert.Equal(t, "kubernetes.io/hostname", expr["key"])
		assert.Equal(t, "In", expr["operator"])
		assert.Equal(t, []any{"mini-node"}, expr["values"])

		pvCache := findDocByKindAndName(t, docs, "PersistentVolume", "berth-vol-cache")
		pvCacheSpec := pvCache["spec"].(map[string]any)
		assert.Equal(t, "16Gi", pvCacheSpec["capacity"].(map[string]any)["storage"])
		assert.Equal(t, "/var/lib/berth/volumes/cache/sub", pvCacheSpec["local"].(map[string]any)["path"])
	})

	t.Run("rejects nil and invalid specs", func(t *testing.T) {
		t.Parallel()
		badSpec := config.DefaultSpec()
		badSpec.Metadata.Name = "BAD"

		_, err := RenderStaticLocalPVs(nil)
		require.Error(t, err)
		_, err = RenderStaticLocalPVs(&badSpec)
		require.Error(t, err)
	})
}

func TestRenderNamespaceManifest(t *testing.T) {
	t.Parallel()

	raw, err := RenderNamespaceManifest("app-ns", config.PSALevelRestricted, config.PSALevelRestricted, config.PSALevelRestricted)
	require.NoError(t, err)
	docs := decodeAllYAMLDocs(t, raw)
	require.Len(t, docs, 1)
	ns := findDocByKindAndName(t, docs, "Namespace", "app-ns")
	labels := ns["metadata"].(map[string]any)["labels"].(map[string]any)
	assert.Equal(t, "restricted", labels[psaEnforceLabel])
	assert.Equal(t, "latest", labels[psaEnforceVersionLabel])
	assert.Equal(t, "latest", labels[psaWarnVersionLabel])
	assert.Equal(t, "latest", labels[psaAuditVersionLabel])

	_, err = RenderNamespaceManifest("../escape", config.PSALevelRestricted, config.PSALevelRestricted, config.PSALevelRestricted)
	require.Error(t, err)
	_, err = RenderNamespaceManifest("app-ns", "invalid-level", config.PSALevelRestricted, config.PSALevelRestricted)
	require.Error(t, err)
}

func parseCorefileServerBlocks(t *testing.T, corefile string) map[string]string {
	t.Helper()
	blocks := make(map[string]string)
	var curKey string
	var curBody strings.Builder
	depth := 0
	for line := range strings.SplitSeq(corefile, "\n") {
		trimmed := strings.TrimSpace(line)
		if depth == 0 {
			if before, ok := strings.CutSuffix(trimmed, "{"); ok {
				curKey = strings.TrimSpace(before)
				curBody.Reset()
				depth = 1
			}
			continue
		}
		opens := strings.Count(line, "{")
		closes := strings.Count(line, "}")
		depth += opens - closes
		if depth == 0 {
			blocks[curKey] = curBody.String()
			curKey = ""
			continue
		}
		curBody.WriteString(line)
		curBody.WriteByte('\n')
	}
	require.Equal(t, 0, depth, "unbalanced braces in Corefile")
	return blocks
}
