package distro

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/config"
)

const (
	maxServerCAPEMBytes   = 64 * 1024
	maxAPIResponseBytes   = 4 << 20
	defaultHTTPTimeout    = 60 * time.Second
	defaultPollInterval   = 2 * time.Second
	defaultReadyTimeout   = 5 * time.Minute
	defaultFieldManager   = "berth"
	applyPatchContentType = "application/apply-patch+yaml"
	mergePatchContentType = "application/merge-patch+json"
)

// ErrRedirectBlocked is returned whenever the Kubernetes API server responds with any 3xx redirect.
var ErrRedirectBlocked = errors.New("HTTP redirect rejected by pinned Kubernetes client")

// APIStatusError captures a non-2xx HTTP response from the Kubernetes API server.
type APIStatusError struct {
	Method     string
	Path       string
	StatusCode int
	Body       string
}

// Error formats the API status failure concisely.
func (e *APIStatusError) Error() string {
	return fmt.Sprintf("kubernetes API %s %s returned HTTP %d: %s",
		e.Method, e.Path, e.StatusCode, strings.TrimSpace(e.Body))
}

// K8sClientOption customizes optional K8sClient behavior for callers and tests.
type K8sClientOption func(*k8sClientOptions)

type k8sClientOptions struct {
	now          func() time.Time
	httpTimeout  time.Duration
	pollInterval time.Duration
	fieldManager string
}

// WithClock overrides the wall clock used to validate client certificate lifetimes.
func WithClock(fn func() time.Time) K8sClientOption {
	return func(o *k8sClientOptions) {
		if fn != nil {
			o.now = fn
		}
	}
}

// WithHTTPTimeout overrides the per-request HTTP timeout.
func WithHTTPTimeout(d time.Duration) K8sClientOption {
	return func(o *k8sClientOptions) {
		if d > 0 {
			o.httpTimeout = d
		}
	}
}

// WithPollInterval overrides the readiness polling interval.
func WithPollInterval(d time.Duration) K8sClientOption {
	return func(o *k8sClientOptions) {
		if d > 0 {
			o.pollInterval = d
		}
	}
}

// WithFieldManager overrides the server-side apply fieldManager query value.
func WithFieldManager(name string) K8sClientOption {
	return func(o *k8sClientOptions) {
		if strings.TrimSpace(name) != "" {
			o.fieldManager = strings.TrimSpace(name)
		}
	}
}

// K8sClient is a hardened pure-stdlib mTLS Kubernetes API client pinned exclusively
// to https://<guestVPNIP>:6443 and root-owned server CA PEM.
type K8sClient struct {
	baseURL            string
	httpClient         *http.Client
	transport          *http.Transport
	pollInterval       time.Duration
	fieldManager       string
	clientCertNotAfter time.Time
}

// NewK8sClient builds a K8sClient hard-pinned to https://<spec.GuestVPNIP()>:6443,
// loading RootCAs exclusively from caPEM and client cert/key exclusively from
// bounded <=32 KiB berth-kubeconfig stdout.
func NewK8sClient(spec *config.ClusterSpec, caPEM, kubeconfigYAML []byte, opts ...K8sClientOption) (*K8sClient, error) {
	if spec == nil {
		return nil, errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("invalid cluster spec: %w", err)
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return nil, err
	}
	endpoint := "https://" + net.JoinHostPort(guestVPN.String(), strconv.Itoa(DefaultK8sAPIPort))
	return NewK8sClientWithEndpoint(endpoint, caPEM, kubeconfigYAML, opts...)
}

// NewK8sClientWithEndpoint builds a hardened K8sClient pinned to an explicit
// https://<ipv4>:<port> endpoint while preserving all proxy, redirect, CA, and
// client-certificate invariants.
func NewK8sClientWithEndpoint(endpoint string, caPEM, kubeconfigYAML []byte, opts ...K8sClientOption) (*K8sClient, error) {
	cfg := k8sClientOptions{
		now:          time.Now,
		httpTimeout:  defaultHTTPTimeout,
		pollInterval: defaultPollInterval,
		fieldManager: defaultFieldManager,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	pinnedURL, err := validatePinnedEndpoint(endpoint)
	if err != nil {
		return nil, err
	}

	now := cfg.now()
	caCert, err := validateServerCAPEMAt(caPEM, now)
	if err != nil {
		return nil, err
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	clientCert, leaf, err := ParseKubeconfigClientCreds(kubeconfigYAML, now)
	if err != nil {
		return nil, err
	}

	tr := &http.Transport{
		Proxy: nil, // Never consult HTTP_PROXY/HTTPS_PROXY environment variables.
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			RootCAs:      caPool,
			Certificates: []tls.Certificate{clientCert},
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}

	return &K8sClient{
		baseURL:   pinnedURL,
		transport: tr,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   cfg.httpTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return ErrRedirectBlocked
			},
		},
		pollInterval:       cfg.pollInterval,
		fieldManager:       cfg.fieldManager,
		clientCertNotAfter: leaf.NotAfter,
	}, nil
}

// ValidateServerCAPEM verifies that caPEM encodes strictly one valid, non-expired
// X.509 CA certificate with no extra PEM blocks or trailing data.
func ValidateServerCAPEM(caPEM []byte) (*x509.Certificate, error) {
	return validateServerCAPEMAt(caPEM, time.Now())
}

func validateServerCAPEMAt(caPEM []byte, now time.Time) (*x509.Certificate, error) {
	trimmed := bytes.TrimSpace(caPEM)
	if len(trimmed) == 0 {
		return nil, errors.New("server CA PEM must not be empty")
	}
	if len(trimmed) > maxServerCAPEMBytes {
		return nil, fmt.Errorf("server CA PEM (%d bytes) exceeds %d-byte limit", len(trimmed), maxServerCAPEMBytes)
	}
	block, rest := pem.Decode(trimmed)
	if block == nil {
		return nil, errors.New("server CA PEM does not contain a valid PEM block")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("server CA PEM block type %q must be CERTIFICATE", block.Type)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("server CA PEM must contain strictly one certificate block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse server CA X.509 certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("server CA certificate must have BasicConstraints CA:TRUE")
	}
	if !cert.NotAfter.After(now) {
		return nil, fmt.Errorf("server CA certificate expired at %s", cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return cert, nil
}

type minimalKubeconfig struct {
	Users []minimalKubeconfigUserEntry `yaml:"users"`
}

type minimalKubeconfigUserEntry struct {
	Name string                  `yaml:"name"`
	User minimalKubeconfigClient `yaml:"user"`
}

type minimalKubeconfigClient struct {
	ClientCertificateData string `yaml:"client-certificate-data"`
	ClientKeyData         string `yaml:"client-key-data"`
}

// ParseKubeconfigClientCreds extracts ONLY client-certificate-data and client-key-data
// from bounded <=32 KiB kubeconfig YAML (ignoring server URL and CA data), verifies
// the keypair, and enforces CN=berth-operator, O=berth:operators, and NotAfter <= now+8h+5m.
func ParseKubeconfigClientCreds(kubeconfigYAML []byte, now time.Time) (tls.Certificate, *x509.Certificate, error) {
	if len(kubeconfigYAML) == 0 {
		return tls.Certificate{}, nil, errors.New("kubeconfig output must not be empty")
	}
	if len(kubeconfigYAML) > DefaultMaxKubeconfigBytes {
		return tls.Certificate{}, nil, fmt.Errorf("kubeconfig output (%d bytes) exceeds %d-byte cap",
			len(kubeconfigYAML), DefaultMaxKubeconfigBytes)
	}

	var kc minimalKubeconfig
	if err := yaml.Unmarshal(kubeconfigYAML, &kc); err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("decode kubeconfig YAML: %w", err)
	}
	certB64, keyB64, err := selectOperatorCreds(kc.Users)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	certPEM, err := base64.StdEncoding.DecodeString(strings.TrimSpace(certB64))
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("decode client-certificate-data: %w", err)
	}
	keyPEM, err := base64.StdEncoding.DecodeString(strings.TrimSpace(keyB64))
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("decode client-key-data: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("load operator client keypair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return tls.Certificate{}, nil, errors.New("operator client certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("parse operator leaf certificate: %w", err)
	}
	if err := validateOperatorLeafCert(leaf, now); err != nil {
		return tls.Certificate{}, nil, err
	}
	pair.Leaf = leaf
	return pair, leaf, nil
}

func selectOperatorCreds(users []minimalKubeconfigUserEntry) (certB64, keyB64 string, err error) {
	for _, entry := range users {
		if entry.Name != OperatorCommonName {
			continue
		}
		if entry.User.ClientCertificateData == "" || entry.User.ClientKeyData == "" {
			return "", "", errors.New("kubeconfig user berth-operator missing client-certificate-data or client-key-data")
		}
		return entry.User.ClientCertificateData, entry.User.ClientKeyData, nil
	}
	return "", "", errors.New("kubeconfig does not contain user berth-operator with embedded client credentials")
}

func validateOperatorLeafCert(leaf *x509.Certificate, now time.Time) error {
	if leaf.IsCA {
		return errors.New("operator client certificate must not be a CA")
	}
	if leaf.Subject.CommonName != OperatorCommonName {
		return fmt.Errorf("operator client cert CN %q must be %q", leaf.Subject.CommonName, OperatorCommonName)
	}
	if len(leaf.Subject.Organization) != 1 || leaf.Subject.Organization[0] != OperatorGroup {
		return fmt.Errorf("operator client cert Organization %v must be strictly [%q]", leaf.Subject.Organization, OperatorGroup)
	}
	if leaf.NotBefore.After(now.Add(OperatorCertTTLSkew)) {
		return fmt.Errorf("operator client cert notBefore %s is too far in the future", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if !leaf.NotAfter.After(now) {
		return fmt.Errorf("operator client cert expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	maxNotAfter := now.Add(MaxOperatorCertTTL + OperatorCertTTLSkew)
	if leaf.NotAfter.After(maxNotAfter) {
		return fmt.Errorf("operator client cert notAfter %s exceeds maximum allowed %s",
			leaf.NotAfter.UTC().Format(time.RFC3339), maxNotAfter.UTC().Format(time.RFC3339))
	}
	maxSpan := MaxOperatorCertTTL + OperatorCertTTLSkew
	if span := leaf.NotAfter.Sub(leaf.NotBefore); span > maxSpan {
		return fmt.Errorf("operator client cert validity span %s exceeds maximum allowed %s", span, maxSpan)
	}
	return nil
}

func validatePinnedEndpoint(endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("parse Kubernetes API endpoint %q: %w", endpoint, err)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("kubernetes API endpoint %q must use https scheme", endpoint)
	}
	if u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("kubernetes API endpoint %q must be a bare https://<ipv4>:<port> origin", endpoint)
	}
	host := u.Hostname()
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is4() {
		return "", fmt.Errorf("kubernetes API endpoint host %q must be an IPv4 address", host)
	}
	portStr := u.Port()
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("kubernetes API endpoint port %q must be between 1 and 65535", portStr)
	}
	return "https://" + net.JoinHostPort(addr.String(), strconv.Itoa(port)), nil
}

// BaseURL returns the hard-pinned https://<ipv4>:<port> API server origin.
func (c *K8sClient) BaseURL() string {
	return c.baseURL
}

// ClientCertNotAfter returns the expiration time of the embedded operator client certificate.
func (c *K8sClient) ClientCertNotAfter() time.Time {
	if c == nil {
		return time.Time{}
	}
	return c.clientCertNotAfter
}

// CloseIdleConnections releases any idle TLS connections held by the transport.
func (c *K8sClient) CloseIdleConnections() {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

// Readyz verifies that the Kubernetes API server /readyz endpoint returns HTTP 200 "ok".
func (c *K8sClient) Readyz(ctx context.Context) error {
	body, err := c.doRequest(ctx, http.MethodGet, "/readyz", "", "text/plain", nil)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(body)) != "ok" {
		return fmt.Errorf("kubernetes API /readyz returned unexpected body %q", strings.TrimSpace(string(body)))
	}
	return nil
}

// GetObject fetches a single Kubernetes API resource JSON document at apiPath.
func (c *K8sClient) GetObject(ctx context.Context, apiPath string) ([]byte, error) {
	if err := validateAPIPath(apiPath); err != nil {
		return nil, err
	}
	return c.doRequest(ctx, http.MethodGet, apiPath, "", "application/json", nil)
}

// PatchJSONMerge applies an RFC 7396 JSON merge patch to apiPath.
func (c *K8sClient) PatchJSONMerge(ctx context.Context, apiPath string, patchBytes []byte) error {
	if err := validateAPIPath(apiPath); err != nil {
		return err
	}
	if len(bytes.TrimSpace(patchBytes)) == 0 || !json.Valid(patchBytes) {
		return errors.New("JSON merge patch payload must be valid non-empty JSON")
	}
	_, err := c.doRequest(ctx, http.MethodPatch, apiPath, mergePatchContentType, "application/json", patchBytes)
	return err
}

// PatchConfigMapData updates keys in ConfigMap.data via JSON merge patch.
func (c *K8sClient) PatchConfigMapData(ctx context.Context, namespace, name string, data map[string]string) error {
	if err := validatePathSegment("namespace", namespace); err != nil {
		return err
	}
	if err := validatePathSegment("configmap name", name); err != nil {
		return err
	}
	if len(data) == 0 {
		return errors.New("configmap patch data must not be empty")
	}
	payload, err := json.Marshal(map[string]any{"data": data})
	if err != nil {
		return fmt.Errorf("marshal configmap patch: %w", err)
	}
	apiPath := "/api/v1/namespaces/" + namespace + "/configmaps/" + name
	return c.PatchJSONMerge(ctx, apiPath, payload)
}

// PatchDeploymentPodAnnotation reconciles a single Pod-template annotation on a
// Deployment to trigger a clean rolling update.
func (c *K8sClient) PatchDeploymentPodAnnotation(ctx context.Context, namespace, name, key, value string) error {
	if err := validatePathSegment("namespace", namespace); err != nil {
		return err
	}
	if err := validatePathSegment("deployment name", name); err != nil {
		return err
	}
	if strings.TrimSpace(key) == "" {
		return errors.New("annotation key must not be empty")
	}
	payload, err := json.Marshal(map[string]any{
		"spec": map[string]any{
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]string{key: value},
				},
			},
		},
	})
	if err != nil {
		return fmt.Errorf("marshal deployment annotation patch: %w", err)
	}
	apiPath := "/apis/apps/v1/namespaces/" + namespace + "/deployments/" + name
	return c.PatchJSONMerge(ctx, apiPath, payload)
}

type manifestHeader struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name      string `yaml:"name"`
		Namespace string `yaml:"namespace"`
	} `yaml:"metadata"`
}

// ApplyManifest performs server-side apply (PATCH ?fieldManager=berth&force=true,
// application/apply-patch+yaml) for every YAML document in yamlDoc.
func (c *K8sClient) ApplyManifest(ctx context.Context, yamlDoc []byte) error {
	if len(bytes.TrimSpace(yamlDoc)) == 0 {
		return errors.New("manifest YAML must not be empty")
	}
	dec := yaml.NewDecoder(bytes.NewReader(yamlDoc))
	applied := 0
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("decode manifest YAML document %d: %w", applied+1, err)
		}
		if isEmptyYAMLDoc(&node) {
			continue
		}
		if err := c.applySingleDoc(ctx, &node); err != nil {
			return err
		}
		applied++
	}
	if applied == 0 {
		return errors.New("manifest YAML contained no Kubernetes objects")
	}
	return nil
}

func (c *K8sClient) applySingleDoc(ctx context.Context, node *yaml.Node) error {
	var hdr manifestHeader
	if err := node.Decode(&hdr); err != nil {
		return fmt.Errorf("decode manifest metadata: %w", err)
	}
	apiPath, err := resourceAPIPath(hdr.APIVersion, hdr.Kind, hdr.Metadata.Namespace, hdr.Metadata.Name)
	if err != nil {
		return err
	}
	docBytes, err := yaml.Marshal(node)
	if err != nil {
		return fmt.Errorf("encode %s/%s YAML for server-side apply: %w", hdr.Kind, hdr.Metadata.Name, err)
	}
	query := "?fieldManager=" + url.QueryEscape(c.fieldManager) + "&force=true"
	_, err = c.doRequest(ctx, http.MethodPatch, apiPath+query, applyPatchContentType, "application/json", docBytes)
	if err != nil {
		return fmt.Errorf("server-side apply %s %s: %w", hdr.Kind, hdr.Metadata.Name, err)
	}
	return nil
}

func isEmptyYAMLDoc(node *yaml.Node) bool {
	if node == nil || node.Kind == 0 {
		return true
	}
	if node.Kind == yaml.DocumentNode {
		if len(node.Content) == 0 {
			return true
		}
		return node.Content[0].Kind == yaml.ScalarNode && node.Content[0].Tag == "!!null"
	}
	return false
}

type resourceSpec struct {
	plural     string
	namespaced bool
}

var knownResources = map[string]resourceSpec{
	"v1/Namespace":             {plural: "namespaces", namespaced: false},
	"v1/Node":                  {plural: "nodes", namespaced: false},
	"v1/PersistentVolume":      {plural: "persistentvolumes", namespaced: false},
	"v1/ServiceAccount":        {plural: "serviceaccounts", namespaced: true},
	"v1/ConfigMap":             {plural: "configmaps", namespaced: true},
	"v1/Secret":                {plural: "secrets", namespaced: true},
	"v1/Service":               {plural: "services", namespaced: true},
	"v1/Pod":                   {plural: "pods", namespaced: true},
	"v1/PersistentVolumeClaim": {plural: "persistentvolumeclaims", namespaced: true},
	"v1/Endpoints":             {plural: "endpoints", namespaced: true},
	"apps/v1/Deployment":       {plural: "deployments", namespaced: true},
	"apps/v1/DaemonSet":        {plural: "daemonsets", namespaced: true},
	"apps/v1/StatefulSet":      {plural: "statefulsets", namespaced: true},
	"apps/v1/ReplicaSet":       {plural: "replicasets", namespaced: true},
	"rbac.authorization.k8s.io/v1/ClusterRole":                         {plural: "clusterroles", namespaced: false},
	"rbac.authorization.k8s.io/v1/ClusterRoleBinding":                  {plural: "clusterrolebindings", namespaced: false},
	"rbac.authorization.k8s.io/v1/Role":                                {plural: "roles", namespaced: true},
	"rbac.authorization.k8s.io/v1/RoleBinding":                         {plural: "rolebindings", namespaced: true},
	"networking.k8s.io/v1/NetworkPolicy":                               {plural: "networkpolicies", namespaced: true},
	"storage.k8s.io/v1/StorageClass":                                   {plural: "storageclasses", namespaced: false},
	"admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy":        {plural: "validatingadmissionpolicies", namespaced: false},
	"admissionregistration.k8s.io/v1/ValidatingAdmissionPolicyBinding": {plural: "validatingadmissionpolicybindings", namespaced: false},
	"admissionregistration.k8s.io/v1/ValidatingWebhookConfiguration":   {plural: "validatingwebhookconfigurations", namespaced: false},
	"admissionregistration.k8s.io/v1/MutatingWebhookConfiguration":     {plural: "mutatingwebhookconfigurations", namespaced: false},
	"apiextensions.k8s.io/v1/CustomResourceDefinition":                 {plural: "customresourcedefinitions", namespaced: false},
	"scheduling.k8s.io/v1/PriorityClass":                               {plural: "priorityclasses", namespaced: false},
	"policy/v1/PodDisruptionBudget":                                    {plural: "poddisruptionbudgets", namespaced: true},
	"batch/v1/Job":                                                     {plural: "jobs", namespaced: true},
	"batch/v1/CronJob":                                                 {plural: "cronjobs", namespaced: true},
	"discovery.k8s.io/v1/EndpointSlice":                                {plural: "endpointslices", namespaced: true},
	"coordination.k8s.io/v1/Lease":                                     {plural: "leases", namespaced: true},
	"cilium.io/v2/CiliumNetworkPolicy":                                 {plural: "ciliumnetworkpolicies", namespaced: true},
	"cilium.io/v2/CiliumClusterwideNetworkPolicy":                      {plural: "ciliumclusterwidenetworkpolicies", namespaced: false},
	"cilium.io/v2/CiliumLoadBalancerIPPool":                            {plural: "ciliumloadbalancerippools", namespaced: false},
	"cilium.io/v2/CiliumNodeConfig":                                    {plural: "ciliumnodeconfigs", namespaced: true},
	"cilium.io/v2/CiliumL2AnnouncementPolicy":                          {plural: "ciliuml2announcementpolicies", namespaced: false},
	"cilium.io/v2/CiliumCIDRGroup":                                     {plural: "ciliumcidrgroups", namespaced: false},
	"cilium.io/v2alpha1/CiliumLoadBalancerIPPool":                      {plural: "ciliumloadbalancerippools", namespaced: false},
	"cilium.io/v2alpha1/CiliumL2AnnouncementPolicy":                    {plural: "ciliuml2announcementpolicies", namespaced: false},
	"cilium.io/v2alpha1/CiliumCIDRGroup":                               {plural: "ciliumcidrgroups", namespaced: false},
}

func resourceAPIPath(apiVersion, kind, namespace, name string) (string, error) {
	if apiVersion == "" || kind == "" {
		return "", errors.New("manifest missing apiVersion or kind")
	}
	if err := validatePathSegment("metadata.name", name); err != nil {
		return "", err
	}
	spec, ok := knownResources[apiVersion+"/"+kind]
	if !ok {
		return "", fmt.Errorf("unsupported Kubernetes resource %s %s", apiVersion, kind)
	}
	prefix := "/apis/" + apiVersion
	if apiVersion == "v1" {
		prefix = "/api/v1"
	}
	if spec.namespaced {
		if err := validatePathSegment("metadata.namespace", namespace); err != nil {
			return "", fmt.Errorf("%s %s requires metadata.namespace: %w", kind, name, err)
		}
		return prefix + "/namespaces/" + namespace + "/" + spec.plural + "/" + name, nil
	}
	return prefix + "/" + spec.plural + "/" + name, nil
}

type deploymentStatusDoc struct {
	Metadata struct {
		Generation int64 `json:"generation"`
	} `json:"metadata"`
	Spec struct {
		Replicas *int32 `json:"replicas"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration int64 `json:"observedGeneration"`
		UpdatedReplicas    int32 `json:"updatedReplicas"`
		ReadyReplicas      int32 `json:"readyReplicas"`
		AvailableReplicas  int32 `json:"availableReplicas"`
	} `json:"status"`
}

// WaitDeploymentReady polls Deployment status until observedGeneration catches up
// and all desired replicas are updated, ready, and available.
func (c *K8sClient) WaitDeploymentReady(ctx context.Context, namespace, name string, timeout time.Duration) error {
	if err := validatePathSegment("namespace", namespace); err != nil {
		return err
	}
	if err := validatePathSegment("deployment name", name); err != nil {
		return err
	}
	apiPath := "/apis/apps/v1/namespaces/" + namespace + "/deployments/" + name
	return c.waitUntilReady(ctx, timeout, "deployment "+namespace+"/"+name, func(callCtx context.Context) (bool, string, error) {
		raw, err := c.GetObject(callCtx, apiPath)
		if err != nil {
			if isRetryableK8sErr(callCtx, err) {
				return false, err.Error(), nil
			}
			return false, "", err
		}
		var dep deploymentStatusDoc
		if err := json.Unmarshal(raw, &dep); err != nil {
			return false, "", fmt.Errorf("decode deployment status: %w", err)
		}
		desired := int32(1)
		if dep.Spec.Replicas != nil {
			desired = *dep.Spec.Replicas
		}
		if desired <= 0 {
			return false, "desired replicas is 0", nil
		}
		ready := dep.Status.ObservedGeneration >= dep.Metadata.Generation &&
			dep.Status.UpdatedReplicas >= desired &&
			dep.Status.ReadyReplicas >= desired &&
			dep.Status.AvailableReplicas >= desired
		detail := fmt.Sprintf("gen=%d/%d updated=%d ready=%d available=%d desired=%d",
			dep.Status.ObservedGeneration, dep.Metadata.Generation,
			dep.Status.UpdatedReplicas, dep.Status.ReadyReplicas, dep.Status.AvailableReplicas, desired)
		return ready, detail, nil
	})
}

type daemonSetStatusDoc struct {
	Metadata struct {
		Generation int64 `json:"generation"`
	} `json:"metadata"`
	Status struct {
		ObservedGeneration     int64 `json:"observedGeneration"`
		DesiredNumberScheduled int32 `json:"desiredNumberScheduled"`
		UpdatedNumberScheduled int32 `json:"updatedNumberScheduled"`
		NumberReady            int32 `json:"numberReady"`
		NumberAvailable        int32 `json:"numberAvailable"`
	} `json:"status"`
}

// WaitDaemonSetReady polls DaemonSet status until observedGeneration catches up
// and all desired pods are updated, ready, and available.
func (c *K8sClient) WaitDaemonSetReady(ctx context.Context, namespace, name string, timeout time.Duration) error {
	if err := validatePathSegment("namespace", namespace); err != nil {
		return err
	}
	if err := validatePathSegment("daemonset name", name); err != nil {
		return err
	}
	apiPath := "/apis/apps/v1/namespaces/" + namespace + "/daemonsets/" + name
	return c.waitUntilReady(ctx, timeout, "daemonset "+namespace+"/"+name, func(callCtx context.Context) (bool, string, error) {
		raw, err := c.GetObject(callCtx, apiPath)
		if err != nil {
			if isRetryableK8sErr(callCtx, err) {
				return false, err.Error(), nil
			}
			return false, "", err
		}
		var ds daemonSetStatusDoc
		if err := json.Unmarshal(raw, &ds); err != nil {
			return false, "", fmt.Errorf("decode daemonset status: %w", err)
		}
		desired := ds.Status.DesiredNumberScheduled
		if desired <= 0 {
			return false, "desiredNumberScheduled is 0", nil
		}
		ready := ds.Status.ObservedGeneration >= ds.Metadata.Generation &&
			ds.Status.UpdatedNumberScheduled >= desired &&
			ds.Status.NumberReady >= desired &&
			ds.Status.NumberAvailable >= desired
		detail := fmt.Sprintf("gen=%d/%d updated=%d ready=%d available=%d desired=%d",
			ds.Status.ObservedGeneration, ds.Metadata.Generation,
			ds.Status.UpdatedNumberScheduled, ds.Status.NumberReady, ds.Status.NumberAvailable, desired)
		return ready, detail, nil
	})
}

func (c *K8sClient) waitUntilReady(
	ctx context.Context,
	timeout time.Duration,
	label string,
	check func(context.Context) (bool, string, error),
) error {
	if timeout <= 0 {
		timeout = defaultReadyTimeout
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	interval := c.pollInterval
	if interval <= 0 {
		interval = defaultPollInterval
	}

	lastState := "pending"
	for {
		ok, detail, err := check(waitCtx)
		if err != nil {
			if waitCtx.Err() != nil {
				return fmt.Errorf("wait for %s ready: %w (last state: %s)", label, waitCtx.Err(), lastState)
			}
			return fmt.Errorf("check %s readiness: %w", label, err)
		}
		if ok {
			return nil
		}
		if detail != "" {
			lastState = detail
		}
		timer := time.NewTimer(interval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return fmt.Errorf("wait for %s ready: %w (last state: %s)", label, waitCtx.Err(), lastState)
		case <-timer.C:
		}
	}
}

func (c *K8sClient) doRequest(ctx context.Context, method, pathWithQuery, contentType, accept string, body []byte) ([]byte, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+pathWithQuery, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build Kubernetes API request %s %s: %w", method, pathWithQuery, err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("kubernetes API %s %s: %w", method, pathWithQuery, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read Kubernetes API response %s %s: %w", method, pathWithQuery, err)
	}
	if len(respBytes) > maxAPIResponseBytes {
		return nil, fmt.Errorf("kubernetes API response %s %s exceeded %d-byte limit", method, pathWithQuery, maxAPIResponseBytes)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, &APIStatusError{
			Method:     method,
			Path:       pathWithQuery,
			StatusCode: resp.StatusCode,
			Body:       string(respBytes),
		}
	}
	return respBytes, nil
}

func isRetryableK8sErr(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	var apiErr *APIStatusError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusNotFound ||
			apiErr.StatusCode == http.StatusTooManyRequests ||
			apiErr.StatusCode >= http.StatusInternalServerError
	}
	if errors.Is(err, ErrRedirectBlocked) || isNonRetryableTLSErr(err) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EPIPE)
}

func isNonRetryableTLSErr(err error) bool {
	var certVerifyErr *tls.CertificateVerificationError
	var unknownAuthErr x509.UnknownAuthorityError
	var certInvalidErr x509.CertificateInvalidError
	var hostnameErr x509.HostnameError
	return errors.As(err, &certVerifyErr) ||
		errors.As(err, &unknownAuthErr) ||
		errors.As(err, &certInvalidErr) ||
		errors.As(err, &hostnameErr)
}

func validateAPIPath(apiPath string) error {
	if !strings.HasPrefix(apiPath, "/") || strings.HasPrefix(apiPath, "//") {
		return fmt.Errorf("API path %q must start with a single '/'", apiPath)
	}
	if strings.Contains(apiPath, "..") || strings.ContainsAny(apiPath, " \t\r\n?#") {
		return fmt.Errorf("API path %q contains disallowed characters or traversal", apiPath)
	}
	return nil
}

func validatePathSegment(label, val string) error {
	if val == "" || val == "." || val == ".." || strings.ContainsAny(val, "/\\ \t\r\n?#") {
		return fmt.Errorf("%s %q is invalid", label, val)
	}
	return nil
}
