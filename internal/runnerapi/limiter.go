package runnerapi

import (
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	maxFailures         = 10
	failureWindow       = time.Minute
	maxTrackedAddresses = 4096
	otherAddresses      = "other"
	sharedIPv6Bits      = 64
)

type failureCount struct {
	count  int
	resets time.Time
}

// failureLimiter stops an address that keeps presenting wrong tokens. Once it
// tracks too many addresses, new ones share a count.
type failureLimiter struct {
	now       func() time.Time
	mutex     sync.Mutex
	addresses map[string]failureCount
}

func newFailureLimiter(now func() time.Time) *failureLimiter {
	return &failureLimiter{now: now, addresses: map[string]failureCount{}}
}

func (l *failureLimiter) key(address string) string {
	if _, tracked := l.addresses[address]; !tracked && len(l.addresses) >= maxTrackedAddresses {
		return otherAddresses
	}
	return address
}

func (l *failureLimiter) blockedFor(address string) time.Duration {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	entry := l.addresses[l.key(address)]
	if entry.count < maxFailures {
		return 0
	}
	return max(0, entry.resets.Sub(l.now()))
}

func (l *failureLimiter) record(address string) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	now := l.now()
	if len(l.addresses) >= maxTrackedAddresses {
		for tracked, entry := range l.addresses {
			if !now.Before(entry.resets) {
				delete(l.addresses, tracked)
			}
		}
	}
	key := l.key(address)
	entry := l.addresses[key]
	if !now.Before(entry.resets) {
		entry = failureCount{resets: now.Add(failureWindow)}
	}
	entry.count++
	l.addresses[key] = entry
}

// clientAddress groups an IPv6 network, because one client can use all of it.
func clientAddress(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		return request.RemoteAddr
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	address = address.Unmap().WithZone("")
	if address.Is6() {
		return netip.PrefixFrom(address, sharedIPv6Bits).Masked().String()
	}
	return address.String()
}
