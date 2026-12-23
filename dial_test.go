package mitm

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"syscall"
	"testing"
)

func TestTLSDialUsesTheDialer(t *testing.T) {
	refused := errors.New("refused")
	p := &Proxy{Dialer: &net.Dialer{Control: func(_, _ string, _ syscall.RawConn) error { return refused }}}
	_, err := p.tlsDial("127.0.0.1:1", "example.com")
	if !errors.Is(err, refused) {
		t.Fatalf("want the dialer's refusal, got %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPlainHTTPUsesTheTransport(t *testing.T) {
	var sent string
	p := &Proxy{
		Wrap: func(h http.Handler) http.Handler { return h },
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			sent = r.URL.String()
			return nil, errors.New("refused")
		}),
	}
	srv := httptest.NewServer(p)
	defer srv.Close()
	proxyURL, _ := url.Parse(srv.URL)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := c.Get("http://example.com/x")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if sent != "http://example.com/x" {
		t.Fatalf("want the request sent through Transport, got %q", sent)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("want 502 from the refused upstream, got %d", resp.StatusCode)
	}
}

func TestRefusedConnectGetsA503(t *testing.T) {
	certPEM, keyPEM, err := GenCA("test")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if ca.Leaf, err = x509.ParseCertificate(ca.Certificate[0]); err != nil {
		t.Fatal(err)
	}
	p := &Proxy{
		CA:     &ca,
		Wrap:   func(h http.Handler) http.Handler { return h },
		Dialer: &net.Dialer{Control: func(_, _ string, _ syscall.RawConn) error { return errors.New("refused") }},
	}
	srv := httptest.NewServer(p)
	defer srv.Close()
	proxyURL, _ := url.Parse(srv.URL)
	// GenerateCert's leaf certificates are already expired when issued, so the client can't verify them.
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	resp, err := c.Get("https://example.com/x")
	if err != nil {
		t.Fatalf("want a 503 from the proxy, got %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("want 503, got %d", resp.StatusCode)
	}
}
