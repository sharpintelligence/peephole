package runnerapi_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/runnerapi"
	"github.com/sharpintelligence/peephole/internal/store"
)

type brittleStore struct {
	*store.Store
	broken *atomic.Bool
}

func (b brittleStore) Runner(ctx context.Context, secret string) (int64, error) {
	if b.broken.Load() {
		panic("secret text")
	}
	return b.Store.Runner(ctx, secret)
}

// TestAPanicIsAnAnswer sends more requests than places to look up a token, so
// that a place that is not given back would block the last one.
func TestAPanicIsAnAnswer(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	broken := &atomic.Bool{}
	f.server = httptest.NewServer(runnerapi.New(runnerapi.Options{
		Store: brittleStore{f.database, broken}, GitHub: f.gitHub, Limits: store.ClaimLimits{Lifetime: time.Hour, MaxAttempts: 3, PerRunner: 2},
		VerdictLifetime: time.Hour, Logger: slog.New(slog.NewTextHandler(f.logs, nil)), Metrics: &metrics.Registry{}, Now: time.Now,
	}))
	t.Cleanup(f.server.Close)
	broken.Store(true)
	for range 4 {
		f.wantRefused(t, f.call(t, http.MethodGet, "reviews", f.token, nil), http.StatusInternalServerError, review.Internal)
	}
	if text := f.logs.String(); !strings.Contains(text, "panic_test.go") {
		t.Errorf("log = %s", text)
	}
	broken.Store(false)
	if got := f.call(t, http.MethodGet, "reviews", f.token, nil); got.status != http.StatusOK {
		t.Errorf("afterwards: %+v", got)
	}
}
