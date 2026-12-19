package distro

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"berth.io/berth/internal/config"
)

type testPKI struct {
	serverCACert   *x509.Certificate
	serverCAKey    *ecdsa.PrivateKey
	serverCAPEM    []byte
	serverTLSCert  tls.Certificate
	rogueCACert    *x509.Certificate
	rogueCAPEM     []byte
	rogueTLSCert   tls.Certificate
	clientCACert   *x509.Certificate
	clientCAKey    *ecdsa.PrivateKey
	clientCAPEM    []byte
	clientCAKeyPEM []byte
	clientCAPool   *x509.CertPool
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	now := time.Now().UTC()

	serverCACert, serverCAKey, serverCAPEM, _ := generateTestCA(t, "berth-test-server-ca", now.Add(-time.Hour), now.Add(24*time.Hour))
	serverTLSCert := generateTestServerCert(t, serverCACert, serverCAKey, now)

	rogueCACert, rogueCAKey, rogueCAPEM, _ := generateTestCA(t, "berth-rogue-ca", now.Add(-time.Hour), now.Add(24*time.Hour))
	rogueTLSCert := generateTestServerCert(t, rogueCACert, rogueCAKey, now)

	clientCACert, clientCAKey, clientCAPEM, clientCAKeyPEM := generateTestCA(t, "berth-test-client-ca", now.Add(-time.Hour), now.Add(24*time.Hour))
	clientPool := x509.NewCertPool()
	clientPool.AddCert(clientCACert)

	return &testPKI{
		serverCACert:   serverCACert,
		serverCAKey:    serverCAKey,
		serverCAPEM:    serverCAPEM,
		serverTLSCert:  serverTLSCert,
		rogueCACert:    rogueCACert,
		rogueCAPEM:     rogueCAPEM,
		rogueTLSCert:   rogueTLSCert,
		clientCACert:   clientCACert,
		clientCAKey:    clientCAKey,
		clientCAPEM:    clientCAPEM,
		clientCAKeyPEM: clientCAKeyPEM,
		clientCAPool:   clientPool,
	}
}

func generateTestCA(t *testing.T, cn string, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return cert, key, certPEM, keyPEM
}

func generateTestServerCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, now time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "kube-apiserver"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return pair
}

func (p *testPKI) mintOperatorKubeconfig(t *testing.T, cn string, orgs []string, notBefore, notAfter time.Time, isCA bool, liedServer string, liedCAPEM []byte) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: cn, Organization: orgs},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.clientCACert, &key.PublicKey, p.clientCAKey)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if liedServer == "" {
		liedServer = "https://10.99.0.1:6443"
	}
	if len(liedCAPEM) == 0 {
		liedCAPEM = p.serverCAPEM
	}
	return fmt.Appendf(nil, `apiVersion: v1
kind: Config
clusters:
- name: berth
  cluster:
    server: %s
    certificate-authority-data: %s
contexts:
- name: berth-operator
  context:
    cluster: berth
    user: berth-operator
current-context: berth-operator
users:
- name: berth-operator
  user:
    client-certificate-data: %s
    client-key-data: %s
`, liedServer,
		base64.StdEncoding.EncodeToString(liedCAPEM),
		base64.StdEncoding.EncodeToString(certPEM),
		base64.StdEncoding.EncodeToString(keyPEM),
	)
}

var (
	loopbackOnce sync.Once
	loopbackOK   bool
)

func canConnectLoopback() bool {
	loopbackOnce.Do(func() {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			return
		}
		defer func() { _ = ln.Close() }()
		conn, err := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			return
		}
		_ = conn.Close()
		loopbackOK = true
	})
	return loopbackOK
}

type pipeListener struct {
	addr   *net.TCPAddr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: DefaultK8sAPIPort},
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return l.addr
}

func (l *pipeListener) dialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	if addr != l.addr.String() {
		return nil, fmt.Errorf("unexpected dial target %q (want %q)", addr, l.addr.String())
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	clientConn, serverConn := net.Pipe()
	select {
	case l.conns <- serverConn:
		return clientConn, nil
	case <-ctx.Done():
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, ctx.Err()
	case <-l.closed:
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, net.ErrClosed
	}
}

type testMTLSServer struct {
	*httptest.Server
	pipe *pipeListener
}

func newTestMTLSServer(t *testing.T, serverCert tls.Certificate, clientCAPool *x509.CertPool, handler http.Handler) *testMTLSServer {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	var pl *pipeListener
	if !canConnectLoopback() {
		_ = srv.Listener.Close()
		pl = newPipeListener()
		srv.Listener = pl
	}
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    clientCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &testMTLSServer{Server: srv, pipe: pl}
}

func (s *testMTLSServer) newClient(t *testing.T, caPEM, kubeconfig []byte, opts ...K8sClientOption) *K8sClient {
	t.Helper()
	client, err := NewK8sClientWithEndpoint(s.URL, caPEM, kubeconfig, opts...)
	require.NoError(t, err)
	if s.pipe != nil {
		client.transport.DialContext = s.pipe.dialContext
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func TestValidateServerCAPEM(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	now := time.Now().UTC()

	t.Run("accepts single valid CA certificate", func(t *testing.T) {
		t.Parallel()
		cert, err := ValidateServerCAPEM(pki.serverCAPEM)
		require.NoError(t, err)
		assert.True(t, cert.IsCA)
		assert.Equal(t, "berth-test-server-ca", cert.Subject.CommonName)
	})

	_, _, expiredCAPEM, _ := generateTestCA(t, "expired-ca", now.Add(-48*time.Hour), now.Add(-time.Hour))
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.serverTLSCert.Certificate[0]})

	tests := []struct {
		name    string
		pemData []byte
		wantErr string
	}{
		{name: "empty", pemData: nil, wantErr: "must not be empty"},
		{name: "oversized", pemData: make([]byte, maxServerCAPEMBytes+1), wantErr: "exceeds"},
		{name: "non-PEM", pemData: []byte("not pem"), wantErr: "valid PEM block"},
		{name: "wrong block type", pemData: pki.clientCAKeyPEM, wantErr: "must be CERTIFICATE"},
		{name: "two PEM certs", pemData: append(append([]byte{}, pki.serverCAPEM...), pki.rogueCAPEM...), wantErr: "strictly one"},
		{name: "corrupt DER", pemData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("bad")}), wantErr: "parse server CA"},
		{name: "non-CA leaf cert", pemData: leafPEM, wantErr: "CA:TRUE"},
		{name: "expired CA", pemData: expiredCAPEM, wantErr: "expired"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ValidateServerCAPEM(tc.pemData)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestParseKubeconfigClientCreds(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	now := time.Now().UTC()

	t.Run("accepts valid <=8h berth-operator credentials", func(t *testing.T) {
		t.Parallel()
		kc := pki.mintOperatorKubeconfig(t, OperatorCommonName, []string{OperatorGroup}, now.Add(-time.Minute), now.Add(8*time.Hour), false, "https://198.51.100.1:9999", pki.rogueCAPEM)
		_, leaf, err := ParseKubeconfigClientCreds(kc, now)
		require.NoError(t, err)
		assert.Equal(t, OperatorCommonName, leaf.Subject.CommonName)
		assert.Contains(t, leaf.Subject.Organization, OperatorGroup)
	})

	oversized := append(
		pki.mintOperatorKubeconfig(t, OperatorCommonName, []string{OperatorGroup}, now.Add(-time.Minute), now.Add(time.Hour), false, "", nil),
		[]byte(strings.Repeat("#", DefaultMaxKubeconfigBytes))...,
	)

	// Build a mismatched cert/key kubeconfig.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	otherKeyDER, err := x509.MarshalECPrivateKey(otherKey)
	require.NoError(t, err)
	otherKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: otherKeyDER})
	mismatchedKC := fmt.Sprintf("users:\n- name: berth-operator\n  user:\n    client-certificate-data: %s\n    client-key-data: %s\n",
		base64.StdEncoding.EncodeToString(pki.serverCAPEM),
		base64.StdEncoding.EncodeToString(otherKeyPEM))

	tests := []struct {
		name    string
		raw     []byte
		wantErr string
	}{
		{name: "empty", raw: nil, wantErr: "must not be empty"},
		{name: "exceeds 32 KiB", raw: oversized, wantErr: "exceeds"},
		{name: "invalid YAML", raw: []byte(":\t:"), wantErr: "decode kubeconfig"},
		{name: "missing berth-operator user", raw: []byte("users:\n- name: other\n"), wantErr: "does not contain user berth-operator"},
		{name: "empty cert/key", raw: []byte("users:\n- name: berth-operator\n  user: {}\n"), wantErr: "missing client-certificate-data"},
		{name: "bad cert base64", raw: []byte("users:\n- name: berth-operator\n  user:\n    client-certificate-data: '***'\n    client-key-data: 'YQ=='\n"), wantErr: "decode client-certificate-data"},
		{name: "bad key base64", raw: []byte("users:\n- name: berth-operator\n  user:\n    client-certificate-data: 'YQ=='\n    client-key-data: '***'\n"), wantErr: "decode client-key-data"},
		{name: "mismatched keypair", raw: []byte(mismatchedKC), wantErr: "load operator client keypair"},
		{name: "wrong CN", raw: pki.mintOperatorKubeconfig(t, "wrong-user", []string{OperatorGroup}, now.Add(-time.Minute), now.Add(time.Hour), false, "", nil), wantErr: "CN"},
		{name: "wrong group", raw: pki.mintOperatorKubeconfig(t, OperatorCommonName, []string{"system:masters"}, now.Add(-time.Minute), now.Add(time.Hour), false, "", nil), wantErr: "Organization"},
		{name: "extra system:masters group rejected", raw: pki.mintOperatorKubeconfig(t, OperatorCommonName, []string{OperatorGroup, "system:masters"}, now.Add(-time.Minute), now.Add(time.Hour), false, "", nil), wantErr: "Organization"},
		{name: "is CA cert", raw: pki.mintOperatorKubeconfig(t, OperatorCommonName, []string{OperatorGroup}, now.Add(-time.Minute), now.Add(time.Hour), true, "", nil), wantErr: "must not be a CA"},
		{name: "future notBefore", raw: pki.mintOperatorKubeconfig(t, OperatorCommonName, []string{OperatorGroup}, now.Add(30*time.Minute), now.Add(time.Hour), false, "", nil), wantErr: "too far in the future"},
		{name: "expired cert", raw: pki.mintOperatorKubeconfig(t, OperatorCommonName, []string{OperatorGroup}, now.Add(-2*time.Hour), now.Add(-time.Minute), false, "", nil), wantErr: "expired"},
		{name: "TTL exceeds 8h+5m", raw: pki.mintOperatorKubeconfig(t, OperatorCommonName, []string{OperatorGroup}, now.Add(-time.Minute), now.Add(8*time.Hour+10*time.Minute), false, "", nil), wantErr: "exceeds maximum allowed"},
		{name: "backdated cert span exceeds 8h+5m", raw: pki.mintOperatorKubeconfig(t, OperatorCommonName, []string{OperatorGroup}, now.Add(-2*time.Hour), now.Add(7*time.Hour), false, "", nil), wantErr: "validity span"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := ParseKubeconfigClientCreds(tc.raw, now)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestK8sClientIgnoresEnvProxy(t *testing.T) {
	// Cannot be parallel because t.Setenv mutates process environment.
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")

	pki := newTestPKI(t)
	now := time.Now().UTC()
	srv := newTestMTLSServer(t, pki.serverTLSCert, pki.clientCAPool, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			_, _ = w.Write([]byte("ok"))
			return
		}
		http.NotFound(w, r)
	}))

	kc := pki.mintOperatorKubeconfig(t, OperatorCommonName, []string{OperatorGroup}, now.Add(-time.Minute), now.Add(time.Hour), false, "https://198.51.100.9:1", pki.rogueCAPEM)
	client := srv.newClient(t, pki.serverCAPEM, kc, WithClock(func() time.Time { return now }))

	assert.Nil(t, client.transport.Proxy, "transport Proxy must be nil")
	assert.NoError(t, client.Readyz(context.Background()), "Proxy: nil must bypass broken HTTPS_PROXY")
}

func TestK8sClientSecurityPinningAndRedirects(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	now := time.Now().UTC()
	kcLying := pki.mintOperatorKubeconfig(t, OperatorCommonName, []string{OperatorGroup}, now.Add(-time.Minute), now.Add(time.Hour), false, "https://198.51.100.2:9999", pki.rogueCAPEM)

	t.Run("NewK8sClient pins https://<guestVPN>:6443 regardless of kubeconfig server", func(t *testing.T) {
		t.Parallel()
		spec := testClusterSpec(t)
		client, err := NewK8sClient(spec, pki.serverCAPEM, kcLying, WithClock(func() time.Time { return now }))
		require.NoError(t, err)
		defer client.CloseIdleConnections()
		assert.Equal(t, "https://10.99.0.1:6443", client.BaseURL())
		assert.Equal(t, now.Add(time.Hour).Truncate(time.Second), client.ClientCertNotAfter())
		var nilClient *K8sClient
		assert.True(t, nilClient.ClientCertNotAfter().IsZero())

		_, err = NewK8sClient(nil, pki.serverCAPEM, kcLying)
		require.Error(t, err)
		badSpec := config.DefaultSpec()
		badSpec.Network.VPNCIDR = "bad"
		_, err = NewK8sClient(&badSpec, pki.serverCAPEM, kcLying)
		require.Error(t, err)
	})

	t.Run("rejects rogue server CA even when guest kubeconfig embeds rogue CA", func(t *testing.T) {
		t.Parallel()
		rogueSrv := newTestMTLSServer(t, pki.rogueTLSCert, pki.clientCAPool, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		client := rogueSrv.newClient(t, pki.serverCAPEM, kcLying, WithClock(func() time.Time { return now }))

		err := client.Readyz(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "certificate")
	})

	t.Run("rejects every 3xx HTTP redirect immediately", func(t *testing.T) {
		t.Parallel()
		codes := []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect}
		for _, code := range codes {
			t.Run(http.StatusText(code), func(t *testing.T) {
				t.Parallel()
				srv := newTestMTLSServer(t, pki.serverTLSCert, pki.clientCAPool, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, "https://127.0.0.1:1/ssrf", code)
				}))
				client := srv.newClient(t, pki.serverCAPEM, kcLying, WithClock(func() time.Time { return now }))

				err := client.Readyz(context.Background())
				require.ErrorIs(t, err, ErrRedirectBlocked)
			})
		}
	})

	t.Run("rejects invalid pinned endpoints", func(t *testing.T) {
		t.Parallel()
		for _, badEP := range []string{
			"http://127.0.0.1:6443",
			"https://example.com:6443",
			"https://127.0.0.1:6443/path",
			"https://user:pass@127.0.0.1:6443",
			"https://127.0.0.1:6443?x=1",
			"https://127.0.0.1",
			"https://127.0.0.1:99999",
			"https://[::1]:6443",
		} {
			_, err := NewK8sClientWithEndpoint(badEP, pki.serverCAPEM, kcLying, WithClock(func() time.Time { return now }))
			require.Error(t, err, "expected error for endpoint %q", badEP)
		}
	})
}

func TestK8sClientOperationsAndReadiness(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	now := time.Now().UTC()
	kc := pki.mintOperatorKubeconfig(t, OperatorCommonName, []string{OperatorGroup}, now.Add(-time.Minute), now.Add(time.Hour), false, "", nil)

	type recordedReq struct {
		method      string
		path        string
		query       string
		contentType string
		body        string
	}
	var (
		mu         sync.Mutex
		reqs       []recordedReq
		depPoll    atomic.Int32
		dsPoll     atomic.Int32
		readyzResp atomic.Value
	)
	readyzResp.Store("ok")

	srv := newTestMTLSServer(t, pki.serverTLSCert, pki.clientCAPool, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, recordedReq{
			method:      r.Method,
			path:        r.URL.Path,
			query:       r.URL.RawQuery,
			contentType: r.Header.Get("Content-Type"),
			body:        string(bodyBytes),
		})
		mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/readyz":
			_, _ = w.Write([]byte(readyzResp.Load().(string)))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/kube-system":
			_, _ = w.Write([]byte(`{"metadata":{"name":"kube-system","labels":{"pod-security.kubernetes.io/enforce":"privileged"}}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/namespaces/kube-system/deployments/coredns":
			step := depPoll.Add(1)
			switch step {
			case 1:
				http.Error(w, "not found", http.StatusNotFound)
			case 2:
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			case 3:
				http.Error(w, "rate limited", http.StatusTooManyRequests)
			case 4:
				_, _ = w.Write([]byte(`{"metadata":{"generation":2},"spec":{"replicas":1},"status":{"observedGeneration":1,"updatedReplicas":0,"readyReplicas":0,"availableReplicas":0}}`))
			default:
				_, _ = w.Write([]byte(`{"metadata":{"generation":2},"spec":{"replicas":1},"status":{"observedGeneration":2,"updatedReplicas":1,"readyReplicas":1,"availableReplicas":1}}`))
			}
		case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/namespaces/kube-system/deployments/never-ready":
			_, _ = w.Write([]byte(`{"metadata":{"generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"updatedReplicas":0,"readyReplicas":0,"availableReplicas":0}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/namespaces/kube-system/deployments/api-err":
			http.Error(w, "forbidden", http.StatusForbidden)
		case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/namespaces/kube-system/daemonsets/cilium":
			step := dsPoll.Add(1)
			switch step {
			case 1:
				http.Error(w, "not found", http.StatusNotFound)
			case 2:
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			case 3:
				_, _ = w.Write([]byte(`{"metadata":{"generation":1},"status":{"observedGeneration":1,"desiredNumberScheduled":0}}`))
			default:
				_, _ = w.Write([]byte(`{"metadata":{"generation":1},"status":{"observedGeneration":1,"desiredNumberScheduled":1,"updatedNumberScheduled":1,"numberReady":1,"numberAvailable":1}}`))
			}
		case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/namespaces/kube-system/daemonsets/api-err":
			http.Error(w, "forbidden", http.StatusForbidden)
		case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/namespaces/kube-system/daemonsets/never-ready":
			_, _ = w.Write([]byte(`{"metadata":{"generation":1},"status":{"observedGeneration":1,"desiredNumberScheduled":1,"updatedNumberScheduled":1,"numberReady":0,"numberAvailable":0}}`))
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "fail-apply"):
			http.Error(w, "unprocessable", http.StatusUnprocessableEntity)
		case r.Method == http.MethodPatch:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))

	client := srv.newClient(t, pki.serverCAPEM, kc,
		WithClock(func() time.Time { return now }),
		WithHTTPTimeout(10*time.Second),
		WithPollInterval(5*time.Millisecond),
		WithFieldManager("berth"),
	)

	ctx := context.Background()

	// Readyz positive & negative.
	require.NoError(t, client.Readyz(ctx))
	readyzResp.Store("degraded")
	require.ErrorContains(t, client.Readyz(ctx), "unexpected body")
	readyzResp.Store("ok")

	// GetObject positive & negative.
	obj, err := client.GetObject(ctx, "/api/v1/namespaces/kube-system")
	require.NoError(t, err)
	assert.Contains(t, string(obj), "privileged")
	_, err = client.GetObject(ctx, "/api/v1/namespaces/missing")
	var apiErr *APIStatusError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusNotFound, apiErr.StatusCode)
	assert.Contains(t, apiErr.Error(), "HTTP 404")
	_, err = client.GetObject(ctx, "/api/../secret")
	require.Error(t, err)
	_, err = client.GetObject(ctx, "//evil.com/path")
	require.Error(t, err)

	// ApplyManifest multi-document (including empty/comment doc, cluster-scoped, namespaced, Cilium, VAP).
	multiYAML := `
# leading comment
---
apiVersion: v1
kind: Namespace
metadata:
  name: berth-system
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: berth-upstream-dns
  namespace: kube-system
data:
  upstream.conf: "forward . 192.168.64.1:53\n"
---
apiVersion: cilium.io/v2alpha1
kind: CiliumLoadBalancerIPPool
metadata:
  name: berth-vip-pool
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: berth-policy-lock
`
	require.NoError(t, client.ApplyManifest(ctx, []byte(multiYAML)))

	// PatchConfigMapData + PatchDeploymentPodAnnotation.
	require.NoError(t, client.PatchConfigMapData(ctx, "kube-system", UpstreamDNSConfigMapName, map[string]string{"upstream.conf": "forward . 192.168.64.2:53\n"}))
	require.NoError(t, client.PatchDeploymentPodAnnotation(ctx, "kube-system", "coredns", UpstreamDNSAnnotationKey, strings.Repeat("c", 64)))

	// Verify recorded PATCH calls.
	mu.Lock()
	snapshot := append([]recordedReq(nil), reqs...)
	mu.Unlock()

	var paths []string
	for _, r := range snapshot {
		if r.method == http.MethodPatch {
			paths = append(paths, r.path+"?"+r.query+"|"+r.contentType)
		}
	}
	assert.Contains(t, paths, "/api/v1/namespaces/berth-system?fieldManager=berth&force=true|application/apply-patch+yaml")
	assert.Contains(t, paths, "/api/v1/namespaces/kube-system/configmaps/berth-upstream-dns?fieldManager=berth&force=true|application/apply-patch+yaml")
	assert.Contains(t, paths, "/apis/cilium.io/v2alpha1/ciliumloadbalancerippools/berth-vip-pool?fieldManager=berth&force=true|application/apply-patch+yaml")
	assert.Contains(t, paths, "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/berth-policy-lock?fieldManager=berth&force=true|application/apply-patch+yaml")
	assert.Contains(t, paths, "/api/v1/namespaces/kube-system/configmaps/berth-upstream-dns?|application/merge-patch+json")
	assert.Contains(t, paths, "/apis/apps/v1/namespaces/kube-system/deployments/coredns?|application/merge-patch+json")

	// Validate patch JSON body for annotation.
	var lastPatch recordedReq
	for _, r := range snapshot {
		if r.path == "/apis/apps/v1/namespaces/kube-system/deployments/coredns" {
			lastPatch = r
		}
	}
	var parsedPatch map[string]any
	require.NoError(t, json.Unmarshal([]byte(lastPatch.body), &parsedPatch))
	gotAnn := parsedPatch["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["annotations"].(map[string]any)
	assert.Equal(t, strings.Repeat("c", 64), gotAnn[UpstreamDNSAnnotationKey])

	// WaitDeploymentReady & WaitDaemonSetReady transitions + timeouts + errors.
	require.NoError(t, client.WaitDeploymentReady(ctx, "kube-system", "coredns", time.Second))
	require.ErrorContains(t, client.WaitDeploymentReady(ctx, "kube-system", "never-ready", 30*time.Millisecond), "deadline exceeded")
	require.ErrorContains(t, client.WaitDeploymentReady(ctx, "kube-system", "api-err", time.Second), "HTTP 403")
	require.Error(t, client.WaitDeploymentReady(ctx, "../bad", "coredns", time.Second))
	require.Error(t, client.WaitDeploymentReady(ctx, "kube-system", "../bad", time.Second))

	require.NoError(t, client.WaitDaemonSetReady(ctx, "kube-system", "cilium", time.Second))
	require.ErrorContains(t, client.WaitDaemonSetReady(ctx, "kube-system", "api-err", time.Second), "HTTP 403")
	require.ErrorContains(t, client.WaitDaemonSetReady(ctx, "kube-system", "never-ready", 30*time.Millisecond), "deadline exceeded")
	require.Error(t, client.WaitDaemonSetReady(ctx, "../bad", "cilium", time.Second))
	require.Error(t, client.WaitDaemonSetReady(ctx, "kube-system", "../bad", time.Second))

	// Negative ApplyManifest & Patch inputs.
	require.Error(t, client.ApplyManifest(ctx, nil))
	require.Error(t, client.ApplyManifest(ctx, []byte("# comment only\n---\n")))
	require.Error(t, client.ApplyManifest(ctx, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: missing-ns\n")))
	require.Error(t, client.ApplyManifest(ctx, []byte("apiVersion: unknown.io/v1\nkind: Widget\nmetadata:\n  name: w\n")))
	require.Error(t, client.ApplyManifest(ctx, []byte("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: fail-apply\n")))
	require.Error(t, client.PatchJSONMerge(ctx, "/bad/../path", []byte(`{}`)))
	require.Error(t, client.PatchJSONMerge(ctx, "/api/v1/namespaces/kube-system", []byte(`not-json`)))
	require.Error(t, client.PatchConfigMapData(ctx, "bad/ns", "cm", map[string]string{"a": "b"}))
	require.Error(t, client.PatchConfigMapData(ctx, "kube-system", "bad/name", map[string]string{"a": "b"}))
	require.Error(t, client.PatchConfigMapData(ctx, "kube-system", "cm", nil))
	require.Error(t, client.PatchDeploymentPodAnnotation(ctx, "bad/ns", "d", "k", "v"))
	require.Error(t, client.PatchDeploymentPodAnnotation(ctx, "kube-system", "bad/d", "k", "v"))
	require.Error(t, client.PatchDeploymentPodAnnotation(ctx, "kube-system", "d", "   ", "v"))
}

func TestIsRetryableK8sErr(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{name: "nil error", ctx: ctx, err: nil, want: false},
		{name: "cancelled ctx", ctx: canceledCtx, err: io.EOF, want: false},
		{name: "HTTP 404", ctx: ctx, err: &APIStatusError{StatusCode: http.StatusNotFound}, want: true},
		{name: "HTTP 429", ctx: ctx, err: &APIStatusError{StatusCode: http.StatusTooManyRequests}, want: true},
		{name: "HTTP 500", ctx: ctx, err: &APIStatusError{StatusCode: http.StatusInternalServerError}, want: true},
		{name: "HTTP 503", ctx: ctx, err: &APIStatusError{StatusCode: http.StatusServiceUnavailable}, want: true},
		{name: "HTTP 400 non-retryable", ctx: ctx, err: &APIStatusError{StatusCode: http.StatusBadRequest}, want: false},
		{name: "HTTP 401 non-retryable", ctx: ctx, err: &APIStatusError{StatusCode: http.StatusUnauthorized}, want: false},
		{name: "HTTP 403 non-retryable", ctx: ctx, err: &APIStatusError{StatusCode: http.StatusForbidden}, want: false},
		{name: "redirect blocked non-retryable", ctx: ctx, err: ErrRedirectBlocked, want: false},
		{name: "wrapped redirect blocked non-retryable", ctx: ctx, err: &url.Error{Op: "Get", URL: "https://10.99.0.1:6443/readyz", Err: ErrRedirectBlocked}, want: false},
		{name: "wrapped x509 UnknownAuthorityError non-retryable", ctx: ctx, err: &url.Error{Op: "Get", URL: "https://10.99.0.1:6443/readyz", Err: x509.UnknownAuthorityError{}}, want: false},
		{name: "tls CertificateVerificationError non-retryable", ctx: ctx, err: &url.Error{Op: "Get", URL: "https://10.99.0.1:6443/readyz", Err: &tls.CertificateVerificationError{Err: errors.New("bad ca")}}, want: false},
		{name: "x509 CertificateInvalidError non-retryable", ctx: ctx, err: &url.Error{Op: "Get", URL: "https://10.99.0.1:6443/readyz", Err: x509.CertificateInvalidError{}}, want: false},
		{name: "x509 HostnameError non-retryable", ctx: ctx, err: &url.Error{Op: "Get", URL: "https://10.99.0.1:6443/readyz", Err: x509.HostnameError{}}, want: false},
		{name: "transient url error", ctx: ctx, err: &url.Error{Op: "Get", URL: "https://10.99.0.1:6443/readyz", Err: io.EOF}, want: true},
		{name: "net error timeout", ctx: ctx, err: &net.DNSError{IsTimeout: true}, want: true},
		{name: "io.EOF", ctx: ctx, err: fmt.Errorf("wrapped: %w", io.EOF), want: true},
		{name: "io.ErrUnexpectedEOF", ctx: ctx, err: io.ErrUnexpectedEOF, want: true},
		{name: "ECONNRESET", ctx: ctx, err: fmt.Errorf("reset: %w", syscall.ECONNRESET), want: true},
		{name: "ECONNREFUSED", ctx: ctx, err: syscall.ECONNREFUSED, want: true},
		{name: "EPIPE", ctx: ctx, err: syscall.EPIPE, want: true},
		{name: "arbitrary error non-retryable", ctx: ctx, err: errors.New("decode failure"), want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, isRetryableK8sErr(tc.ctx, tc.err))
		})
	}
}
