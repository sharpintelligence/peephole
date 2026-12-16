// Package guardedhttp provides the client used for addresses that come from a
// pull request, which must never reach the network peephole itself runs in.
package guardedhttp

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

const (
	requestTimeout  = 30 * time.Second
	dialTimeout     = 10 * time.Second
	maxRedirects    = 5
	secureScheme    = "https"
	sharedRangeBits = 10
)

// ErrRefused marks a request the guard did not allow.
var ErrRefused = errors.New("address refused")

var refusedRanges = []netip.Prefix{
	netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64}), sharedRangeBits),
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
}

type secureTransport struct {
	base http.RoundTripper
}

// NewClient returns a client that only speaks HTTPS, only connects to public
// addresses and ignores proxy settings.
func NewClient() *http.Client {
	dialer := &net.Dialer{Timeout: dialTimeout, Control: checkAddress}
	return &http.Client{
		Timeout:       requestTimeout,
		CheckRedirect: checkRedirect,
		Transport:     secureTransport{base: &http.Transport{DialContext: dialer.DialContext, ForceAttemptHTTP2: true, TLSHandshakeTimeout: dialTimeout}},
	}
}

func (t secureTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != secureScheme {
		return nil, fmt.Errorf("%w: %s is not HTTPS", ErrRefused, request.URL.Redacted())
	}
	return t.base.RoundTrip(request)
}

func checkRedirect(_ *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("%w: too many redirects", ErrRefused)
	}
	return nil
}

func checkAddress(_, address string, _ syscall.RawConn) error {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if !public(endpoint.Addr().Unmap()) {
		return fmt.Errorf("%w: %s is not a public address", ErrRefused, endpoint.Addr())
	}
	return nil
}

func public(address netip.Addr) bool {
	if !address.IsGlobalUnicast() || address.IsPrivate() {
		return false
	}
	for _, refused := range refusedRanges {
		if refused.Contains(address) {
			return false
		}
	}
	return true
}
