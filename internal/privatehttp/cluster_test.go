package privatehttp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

const clusterHost = "ntfy.notify.svc.cluster.local"

func TestClusterServiceNames(t *testing.T) {
	t.Parallel()

	for host, want := range map[string]bool{
		clusterHost:                             true,
		"NTFY.Notify.SVC.cluster.local":         true,
		"pod-0.ntfy.notify.svc.cluster.local":   true,
		"notify.svc.cluster.local":              false,
		".notify.svc.cluster.local":             false,
		"ntfy..svc.cluster.local":               false,
		"svc.cluster.local":                     false,
		"ntfy.notify.svc.cluster.local.":        false,
		"ntfy.notify.svc.cluster.local.example": false,
		"ntfy.notify.svc.cluster.local:80":      false,
		"ntfy.notify.svc.example.local":         false,
		"ntfy.notify.svc.evilcluster.local":     false,
		"ntfy.notifysvc.cluster.local":          false,
		"10.43.0.10":                            false,
		"[fd00::1]":                             false,
		"ntfy.example":                          false,
		"":                                      false,
	} {
		if got := ClusterService(host); got != want {
			t.Errorf("ClusterService(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestClusterAddresses(t *testing.T) {
	t.Parallel()

	for _, address := range []string{
		"127.0.0.1", "127.1.2.3", "::1", "169.254.169.254", "169.254.170.2", "fe80::1", "0.0.0.0", "0.1.2.3", "::",
		"224.0.0.1", "ff02::1", "255.255.255.255", "fd00:ec2::254", "100.100.100.200", "100.64.0.1", "168.63.129.16", "140.82.112.3", "2001:db8::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
	} {
		if clusterAddress(netip.MustParseAddr(address).Unmap()) {
			t.Errorf("%s is allowed", address)
		}
	}
	for _, address := range []string{"10.43.0.10", "172.16.0.1", "192.168.1.1", "fd00::1", "::ffff:10.43.0.10"} {
		if !clusterAddress(netip.MustParseAddr(address).Unmap()) {
			t.Errorf("%s is refused", address)
		}
	}
}

type clusterNetwork struct {
	answers map[string][]netip.Addr
	target  string
	dialled atomic.Int32
	last    atomic.Value
}

func (n *clusterNetwork) lookup(_ context.Context, _, host string) ([]netip.Addr, error) {
	addresses, found := n.answers[strings.TrimSuffix(host, ".")]
	if !strings.HasSuffix(host, ".") {
		return nil, &net.DNSError{Err: "looked up without the root", Name: host}
	}
	if !found {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return addresses, nil
}

func (n *clusterNetwork) dial(ctx context.Context, network, address string) (net.Conn, error) {
	n.dialled.Add(1)
	n.last.Store(address)
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, n.target)
}

func newClusterNetwork(t *testing.T, answers map[string][]netip.Addr, handler http.Handler) (*clusterNetwork, *http.Client) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	network := &clusterNetwork{answers: answers, target: server.Listener.Addr().String()}
	transport := newClusterTransport(network.lookup, network.dial)
	t.Cleanup(transport.CloseIdleConnections)
	return network, &http.Client{Transport: transport}
}

func get(t *testing.T, client *http.Client, address string) (string, error) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, response.Body)
	return response.Header.Get("Seen-Host"), nil
}

func TestClusterTransportReachesAServiceOnItsClusterIP(t *testing.T) {
	t.Parallel()

	answers := map[string][]netip.Addr{clusterHost: {netip.MustParseAddr("10.43.0.10")}}
	network, client := newClusterNetwork(t, answers, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Seen-Host", request.Host)
	}))
	seen, err := get(t, client, "http://"+clusterHost+"/peephole")
	if err != nil {
		t.Fatal(err)
	}
	if seen != clusterHost {
		t.Errorf("the server saw host %q", seen)
	}
	if last := network.last.Load(); last != "10.43.0.10:80" {
		t.Errorf("dialled %v, want the cluster IP", last)
	}
}

func TestClusterTransportRefuses(t *testing.T) {
	t.Parallel()

	answers := map[string][]netip.Addr{
		"loopback.notify.svc.cluster.local":  {netip.MustParseAddr("127.0.0.1")},
		"linklocal.notify.svc.cluster.local": {netip.MustParseAddr("169.254.169.254")},
		"metadata.notify.svc.cluster.local":  {netip.MustParseAddr("fd00:ec2::254")},
		"mixed.notify.svc.cluster.local":     {netip.MustParseAddr("10.43.0.10"), netip.MustParseAddr("::1")},
		"mapped.notify.svc.cluster.local":    {netip.MustParseAddr("::ffff:127.0.0.1")},
		"empty.notify.svc.cluster.local":     {},
		"chat.example":                       {netip.MustParseAddr("10.43.0.10")},
		"10.43.0.10":                         {netip.MustParseAddr("10.43.0.10")},
	}
	network, client := newClusterNetwork(t, answers, http.NotFoundHandler())
	for host := range answers {
		_, err := get(t, client, "http://"+host+"/")
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s: error = %v, want ErrRefused", host, err)
		}
	}
	if count := network.dialled.Load(); count != 0 {
		t.Errorf("dialled %d times", count)
	}
}

func TestClusterTransportIgnoresProxies(t *testing.T) {
	t.Parallel()

	transport := NewClusterTransport()
	if transport.Proxy != nil {
		t.Error("the cluster transport has a proxy")
	}
	if NewTransport().Proxy == nil {
		t.Error("the shared settings lost their proxy")
	}
}

func TestClusterTransportReportsAMissingName(t *testing.T) {
	t.Parallel()

	_, client := newClusterNetwork(t, map[string][]netip.Addr{}, http.NotFoundHandler())
	_, err := get(t, client, "http://"+clusterHost+"/")
	var failure *url.Error
	if !errors.As(err, &failure) || errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "no such host") {
		t.Errorf("error = %v, want the DNS failure", err)
	}
}
