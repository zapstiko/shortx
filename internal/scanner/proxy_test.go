package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zapstiko/shortx/internal/iismock"
)

func TestNormalizeProxyURL(t *testing.T) {
	good := []struct {
		in, want string
	}{
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080"},
		{"127.0.0.1:8080", "http://127.0.0.1:8080"},
		{"localhost:8080", "http://localhost:8080"},
		{"//127.0.0.1:8080", "http://127.0.0.1:8080"},
		{" 127.0.0.1:8080 ", "http://127.0.0.1:8080"},
		{"user:pass@127.0.0.1:8080", "http://user:pass@127.0.0.1:8080"},
		{"https://proxy.example:443", "https://proxy.example:443"},
		{"socks5://127.0.0.1:1080", "socks5://127.0.0.1:1080"},
		{"SOCKS5H://127.0.0.1:1080", "socks5://127.0.0.1:1080"},
		{"socks5://127.0.0.1:1080", "socks5://127.0.0.1:1080"},
		{"[::1]:8080", "http://[::1]:8080"},
		{"", ""},
	}
	for _, tc := range good {
		got, err := NormalizeProxyURL(tc.in)
		if err != nil {
			t.Errorf("NormalizeProxyURL(%q) error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeProxyURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	bad := []string{"not a url", "http://", "ftp://127.0.0.1:21", "://host"}
	for _, in := range bad {
		if got, err := NormalizeProxyURL(in); err == nil {
			t.Errorf("NormalizeProxyURL(%q) = %q, want error", in, got)
		}
	}
}

func TestOptionsNormalizeProxy(t *testing.T) {
	o := Options{ProxyURL: "127.0.0.1:8080"}
	if err := o.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if o.ProxyURL != "http://127.0.0.1:8080" {
		t.Errorf("ProxyURL = %q, want http://127.0.0.1:8080", o.ProxyURL)
	}
}

// makeTestPKI creates a test CA (returned as DER and PEM) and a TLS server
// certificate for 127.0.0.1 signed by that CA.
func makeTestPKI(t *testing.T) (caDER, caPEM []byte, serverTLS tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ShortX Test Proxy CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err = x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server certificate: %v", err)
	}
	return caDER, caPEM, tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}
}

func TestParseProxyCA(t *testing.T) {
	caDER, caPEM, srvTLS := makeTestPKI(t)
	if cert := parseProxyCA(caDER); cert == nil || cert.Subject.CommonName != "ShortX Test Proxy CA" {
		t.Errorf("parseProxyCA(DER) = %v, want test CA", cert)
	}
	if cert := parseProxyCA(caPEM); cert == nil || cert.Subject.CommonName != "ShortX Test Proxy CA" {
		t.Errorf("parseProxyCA(PEM) = %v, want test CA", cert)
	}
	if cert := parseProxyCA([]byte("not a certificate")); cert != nil {
		t.Errorf("parseProxyCA(garbage) = %v, want nil", cert)
	}
	// A leaf (non-CA) certificate must not be trusted as a root.
	if cert := parseProxyCA(srvTLS.Certificate[0]); cert != nil {
		t.Errorf("parseProxyCA(leaf) = %v, want nil", cert)
	}
}

// newTestInterceptProxy starts an HTTP proxy that optionally serves an
// interception CA at http://burp/cert and tunnels CONNECT requests to the
// requested host (like Burp Suite does before re-signing traffic).
func newTestInterceptProxy(t *testing.T, certBody []byte, serveCert bool) *httptest.Server {
	t.Helper()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Errorf("proxy does not support connection hijacking")
				return
			}
			clientConn, _, err := hj.Hijack()
			if err != nil {
				return
			}
			upstream, err := net.DialTimeout("tcp", r.Host, 5*time.Second)
			if err != nil {
				_ = clientConn.Close()
				return
			}
			_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			go func() {
				defer upstream.Close()
				defer clientConn.Close()
				_, _ = io.Copy(upstream, clientConn)
			}()
			go func() {
				defer upstream.Close()
				defer clientConn.Close()
				_, _ = io.Copy(clientConn, upstream)
			}()
			return
		}
		if serveCert && r.URL.Hostname() == "burp" && r.URL.Path == "/cert" {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(certBody)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(proxy.Close)
	return proxy
}

func TestProxyInterceptionCATrust(t *testing.T) {
	caDER, caPEM, srvTLS := makeTestPKI(t)
	target := httptest.NewUnstartedServer(iismock.New(false))
	target.TLS = &tls.Config{Certificates: []tls.Certificate{srvTLS}}
	target.StartTLS()
	defer target.Close()

	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"DER", caDER},
		{"PEM", caPEM},
	} {
		proxy := newTestInterceptProxy(t, tc.body, true)
		var sawProxyCA string
		events := Events{OnLog: func(l LogEntry) {
			if strings.Contains(l.Message, "trusted interception CA") {
				sawProxyCA = l.Message
			}
		}}
		s, err := New(Options{
			ProxyURL:    proxy.URL,
			Timeout:     5 * time.Second,
			Retries:     0,
			Concurrency: 8,
			DetectOnly:  true,
		}, events)
		if err != nil {
			t.Fatalf("%s: New: %v", tc.name, err)
		}
		sum := s.Scan(context.Background(), []string{target.URL})
		s.Close()
		if sum.Reachable != 1 || sum.Vulnerable != 1 {
			t.Errorf("%s: summary = %+v, want reachable+detectable HTTPS target via trusted proxy CA", tc.name, sum)
		}
		if !strings.Contains(sawProxyCA, "ShortX Test Proxy CA") {
			t.Errorf("%s: expected debug log about trusted proxy CA, got %q", tc.name, sawProxyCA)
		}
	}
}

func TestProxyWithoutInterceptionCA(t *testing.T) {
	_, _, srvTLS := makeTestPKI(t)
	target := httptest.NewUnstartedServer(iismock.New(false))
	target.TLS = &tls.Config{Certificates: []tls.Certificate{srvTLS}}
	target.StartTLS()
	defer target.Close()

	proxy := newTestInterceptProxy(t, nil, false) // does not serve /cert
	var targetEv TargetInfo
	events := Events{OnTarget: func(i TargetInfo) { targetEv = i }}
	s, err := New(Options{
		ProxyURL:   proxy.URL,
		Timeout:    5 * time.Second,
		Retries:    2,
		DetectOnly: true,
	}, events)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	sum := s.Scan(context.Background(), []string{target.URL})
	if sum.Reachable != 0 {
		t.Errorf("summary = %+v, want unreachable target (untrusted certificate)", sum)
	}
	for _, want := range []string{"x509", "hint:", "-k", "burp/cert"} {
		if !strings.Contains(targetEv.Error, want) {
			t.Errorf("target error = %q, want substring %q", targetEv.Error, want)
		}
	}
	if sum.Retries != 0 {
		t.Errorf("retries = %d, want 0 (certificate errors should not be retried)", sum.Retries)
	}
}
