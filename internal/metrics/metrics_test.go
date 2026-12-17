package metrics_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sharpintelligence/peephole/internal/metrics"
)

func TestRegistryWritesPrometheusText(t *testing.T) {
	t.Parallel()

	var registry metrics.Registry
	polls := registry.NewCounter("polls_total", "Polls.", "repository", "result")
	remaining := registry.NewGauge("remaining", "Requests left.")
	polls.Increment("acme/shop", "ok")
	polls.Increment("acme/shop", "ok")
	polls.Increment(`a"b`, "failed")
	remaining.Set(12.5)
	polls.Increment("acme/gone", "ok")
	polls.Remove("acme/gone", "ok")
	polls.Remove("acme/shop", "never there")

	recorder := httptest.NewRecorder()
	registry.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	want := `# HELP polls_total Polls.
# TYPE polls_total counter
polls_total{repository="a\"b",result="failed"} 1
polls_total{repository="acme/shop",result="ok"} 2
# HELP remaining Requests left.
# TYPE remaining gauge
remaining 12.5
`
	if recorder.Body.String() != want {
		t.Errorf("got\n%s\nwant\n%s", recorder.Body.String(), want)
	}
}
