package runnerapi

import (
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestWindowLimiterForgetsAfterTheWindow(t *testing.T) {
	t.Parallel()

	now := time.Unix(1000, 0)
	limiter := newWindowLimiter(func() time.Time { return now }, 2)
	for range 2 {
		if _, over := limiter.exceeded("a"); over {
			t.Fatal("over the limit too early")
		}
	}
	if wait, over := limiter.exceeded("a"); !over || wait != window {
		t.Errorf("wait %s, over %t", wait, over)
	}
	if _, over := limiter.exceeded("b"); over {
		t.Error("another key is over the limit")
	}
	now = now.Add(window)
	if _, over := limiter.exceeded("a"); over {
		t.Error("still over the limit after the window")
	}
}

func TestWindowLimiterStaysSmall(t *testing.T) {
	t.Parallel()

	now := time.Unix(1000, 0)
	limiter := newWindowLimiter(func() time.Time { return now }, 2)
	for index := range maxTrackedKeys + 2 {
		limiter.exceeded(strconv.Itoa(index))
	}
	if _, over := limiter.exceeded("another new one"); !over || len(limiter.counts) > maxTrackedKeys+1 {
		t.Errorf("%d keys are tracked", len(limiter.counts))
	}
	now = now.Add(window)
	limiter.exceeded("late")
	if len(limiter.counts) != 1 {
		t.Errorf("%d keys are left", len(limiter.counts))
	}
}

func TestTokenLimiter(t *testing.T) {
	t.Parallel()

	limiter := newTokenLimiter(time.Now)
	release, admitted := limiter.admit("a", verdictLimit)
	if _, again := limiter.admit("a", verdictLimit); !admitted || again {
		t.Errorf("admitted %t, then %t", admitted, again)
	}
	release()
	for range maxPerMinute - 1 {
		release, admitted := limiter.admit("a", verdictLimit)
		if !admitted {
			t.Fatal("refused too early")
		}
		release()
	}
	if _, admitted := limiter.admit("a", verdictLimit); admitted {
		t.Error("no limit on the requests of a minute")
	}
	if _, admitted := limiter.admit("b", verdictLimit); !admitted {
		t.Error("another token is refused")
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
