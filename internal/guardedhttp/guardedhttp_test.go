package guardedhttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAddressesThatAreRefused(t *testing.T) {
	t.Parallel()

	for _, address := range []string{
		"127.0.0.1:443", "10.1.2.3:443", "172.16.0.1:443", "192.168.1.1:443", "169.254.169.254:443", "100.64.0.1:443", "0.0.0.0:443",
		"[::1]:443", "[fe80::1]:443", "[fd00::1]:443", "[::ffff:10.0.0.1]:443", "[64:ff9b::a00:1]:443", "[2002:a00:1::]:443", "224.0.0.1:443", "255.255.255.255:443", "nonsense",
	} {
		if err := checkAddress("tcp", address, nil); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: error = %v, want ErrRefused", address, err)
		}
	}
	for _, address := range []string{"140.82.112.3:443", "[2606:50c0:8000::153]:443"} {
		if err := checkAddress("tcp", address, nil); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
}

func TestClientRefuses(t *testing.T) {
	t.Parallel()

	secure := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(secure.Close)
	for _, address := range []string{secure.URL, "http://example.com/", "ftp://example.com/"} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := NewClient().Do(request)
		if err == nil {
			_ = response.Body.Close()
		}
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s: error = %v, want ErrRefused", address, err)
		}
	}
}

func TestRedirectsAreLimited(t *testing.T) {
	t.Parallel()

	if err := checkRedirect(nil, make([]*http.Request, maxRedirects-1)); err != nil {
		t.Errorf("a short chain: %v", err)
	}
	if err := checkRedirect(nil, make([]*http.Request, maxRedirects)); err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Errorf("a long chain: %v", err)
	}
}

type accepting struct{}

func (accepting) RoundTrip(*http.Request) (*http.Response, error) {
	return httptest.NewRecorder().Result(), nil
}

func TestSecureAddressesPass(t *testing.T) {
	t.Parallel()

	for address, want := range map[string]bool{"https://example.com/": true, "http://example.com/": false} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := secureTransport{base: accepting{}}.RoundTrip(request)
		if err == nil {
			_ = response.Body.Close()
		}
		if (err == nil) != want {
			t.Errorf("%s: %v", address, err)
		}
	}
}
