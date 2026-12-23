package mitm

import (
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
