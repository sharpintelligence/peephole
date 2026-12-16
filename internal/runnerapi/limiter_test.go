package runnerapi

import (
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestFailureLimiterForgetsAfterTheWindow(t *testing.T) {
	t.Parallel()

	now := time.Unix(1000, 0)
	limiter := newFailureLimiter(func() time.Time { return now })
	for range maxFailures {
		if limiter.blockedFor("a") != 0 {
			t.Fatal("blocked too early")
		}
		limiter.record("a")
	}
	if limiter.blockedFor("a") != failureWindow || limiter.blockedFor("b") != 0 {
		t.Error("the wrong address is blocked")
	}
	now = now.Add(failureWindow)
	if limiter.blockedFor("a") != 0 {
		t.Error("still blocked after the window")
	}
}

func TestFailureLimiterStaysSmall(t *testing.T) {
	t.Parallel()

	now := time.Unix(1000, 0)
	limiter := newFailureLimiter(func() time.Time { return now })
	for index := range maxTrackedAddresses + maxFailures {
		limiter.record(strconv.Itoa(index))
	}
	if len(limiter.addresses) > maxTrackedAddresses+1 || limiter.blockedFor("another new one") == 0 {
		t.Errorf("%d addresses are tracked", len(limiter.addresses))
	}
	now = now.Add(failureWindow)
	limiter.record("late")
	if len(limiter.addresses) != 1 {
		t.Errorf("%d addresses are left", len(limiter.addresses))
	}
}

func TestClientAddress(t *testing.T) {
	t.Parallel()

	for remote, want := range map[string]string{
		"192.0.2.1:99": "192.0.2.1", "[::ffff:192.0.2.1]:99": "192.0.2.1", "[2001:db8:1:2:3::4]:99": "2001:db8:1:2::/64", "pipe": "pipe", "name:99": "name",
	} {
		if got := clientAddress(&http.Request{RemoteAddr: remote}); got != want {
			t.Errorf("%s: %s, want %s", remote, got, want)
		}
	}
}
