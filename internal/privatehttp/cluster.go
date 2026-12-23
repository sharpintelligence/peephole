package privatehttp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	clusterServiceSuffix = ".svc.cluster.local"
	clusterServiceLabels = 2
	clusterDialTimeout   = 10 * time.Second
)

// ErrRefused marks a cluster address the transport of NewClusterTransport did not dial.
var ErrRefused = errors.New("address refused")

var refusedClusterRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
}

type lookupFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// ClusterService reports whether host names a Kubernetes Service by its full
// name in the default cluster domain, <service>.<namespace>.svc.cluster.local,
// or a name below one. A port, an IP literal or any other domain is not one.
func ClusterService(host string) bool {
	name, found := strings.CutSuffix(strings.ToLower(host), clusterServiceSuffix)
	if !found {
		return false
	}
	labels := strings.Split(name, ".")
	return len(labels) >= clusterServiceLabels && !slices.Contains(labels, "")
}

// NewClusterTransport returns a transport for plain HTTP to a ClusterService
// host. It ignores proxy settings, dials no other host, and refuses the
// connection when the name resolves to any loopback, link-local, multicast,
// unspecified or cloud metadata address; private addresses, such as a
// Service's cluster IP, are dialled.
func NewClusterTransport() *http.Transport {
	dialer := &net.Dialer{Timeout: clusterDialTimeout}
	return newClusterTransport(net.DefaultResolver.LookupNetIP, dialer.DialContext)
}

func newClusterTransport(lookup lookupFunc, dial dialFunc) *http.Transport {
	transport := NewTransport()
	transport.Proxy = nil
	transport.DialContext = clusterDialer{lookup: lookup, dial: dial}.DialContext
	return transport
}

type clusterDialer struct {
	lookup lookupFunc
	dial   dialFunc
}

func (d clusterDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if !ClusterService(host) {
		return nil, fmt.Errorf("%w: %s is not a cluster Service", ErrRefused, host)
	}
	addresses, err := d.lookup(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("%w: %s has no address", ErrRefused, host)
	}
	for _, resolved := range addresses {
		if !clusterAddress(resolved.Unmap()) {
			return nil, fmt.Errorf("%w: %s resolves to %s", ErrRefused, host, resolved)
		}
	}
	var failures []error
	for _, resolved := range addresses {
		conn, err := d.dial(ctx, network, net.JoinHostPort(resolved.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
		failures = append(failures, err)
	}
	return nil, errors.Join(failures...)
}

func clusterAddress(address netip.Addr) bool {
	if !address.IsGlobalUnicast() {
		return false
	}
	for _, refused := range refusedClusterRanges {
		if refused.Contains(address) {
			return false
		}
	}
	return true
}
