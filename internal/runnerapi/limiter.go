package runnerapi

import (
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	maxFailures    = 10
	maxPerMinute   = 120
	window         = time.Minute
	maxTrackedKeys = 4096
	otherKeys      = "other"
	sharedIPv6Bits = 64
)

// windowLimiter counts events by key in fixed windows. Once it tracks too
// many keys, new ones share a count.
type windowLimiter struct {
	now    func() time.Time
	limit  int
	mutex  sync.Mutex
	counts map[string]windowCount
}

type windowCount struct {
	count  int
	resets time.Time
}

func newWindowLimiter(now func() time.Time, limit int) *windowLimiter {
	return &windowLimiter{now: now, limit: limit, counts: map[string]windowCount{}}
}

// exceeded counts an event and reports whether there were too many, and for how long.
func (l *windowLimiter) exceeded(key string) (wait time.Duration, over bool) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	now := l.now()
	if _, tracked := l.counts[key]; !tracked && len(l.counts) >= maxTrackedKeys {
		for known, entry := range l.counts {
			if !now.Before(entry.resets) {
				delete(l.counts, known)
			}
		}
		if len(l.counts) >= maxTrackedKeys {
			key = otherKeys
		}
	}
	entry := l.counts[key]
	if !now.Before(entry.resets) {
		entry = windowCount{resets: now.Add(window)}
	}
	entry.count++
	l.counts[key] = entry
	return entry.resets.Sub(now), entry.count > l.limit
}

type tokenLimit int

const (
	runnerLimit  tokenLimit = 4
	verdictLimit tokenLimit = 1
)

// tokenLimiter limits what one token has running at a time and how many
// requests it makes in a minute.
type tokenLimiter struct {
	rate    *windowLimiter
	mutex   sync.Mutex
	running map[string]tokenLimit
}

func newTokenLimiter(now func() time.Time) *tokenLimiter {
	return &tokenLimiter{rate: newWindowLimiter(now, maxPerMinute), running: map[string]tokenLimit{}}
}

func (l *tokenLimiter) admit(token string, limit tokenLimit) (release func(), admitted bool) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	if l.running[token] >= limit {
		return nil, false
	}
	if _, over := l.rate.exceeded(token); over {
		return nil, false
	}
	l.running[token]++
	return func() {
		l.mutex.Lock()
		defer l.mutex.Unlock()
		if l.running[token]--; l.running[token] == 0 {
			delete(l.running, token)
		}
	}, true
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
