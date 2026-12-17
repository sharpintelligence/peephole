package guard_test

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/guard"
)

func broken(numbers []int) int { return numbers[7] }

func TestCall(t *testing.T) {
	t.Parallel()

	var log bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&log, nil))
	err := guard.Call(t.Context(), logger, "reading", func() error { broken(nil); return nil })
	if !errors.Is(err, guard.ErrPanic) || !strings.Contains(err.Error(), "reading") {
		t.Errorf("error = %v", err)
	}
	for _, part := range []string{"index out of range", "guard_test.broken", `"task":"reading"`} {
		if !strings.Contains(log.String(), part) {
			t.Errorf("the log lacks %q: %s", part, log.String())
		}
	}
	log.Reset()
	other := errors.New("other")
	if err := guard.Call(t.Context(), logger, "x", func() error { return other }); !errors.Is(err, other) || log.Len() != 0 {
		t.Errorf("an ordinary error became %v, log %s", err, log.String())
	}
}

func TestHandler(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		serve http.HandlerFunc
		want  int
	}{
		"fine":   {func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusAccepted) }, http.StatusAccepted},
		"broken": {func(http.ResponseWriter, *http.Request) { broken(nil) }, http.StatusInternalServerError},
		"broken after a while": {func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusAccepted)
			broken(nil)
		}, http.StatusAccepted},
	} {
		recorder := httptest.NewRecorder()
		guard.Handler(slog.New(slog.DiscardHandler), test.serve).ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil))
		if recorder.Code != test.want {
			t.Errorf("%s: %d", name, recorder.Code)
		}
	}
}

func TestGroup(t *testing.T) {
	t.Parallel()

	results := make([]int, 3)
	var fine guard.Group
	for index := range results {
		fine.Go(func() { results[index] = index + 1 })
	}
	if fine.Wait(); results[0]+results[1]+results[2] != 6 {
		t.Errorf("results = %v", results)
	}
	var log bytes.Buffer
	err := guard.Call(t.Context(), slog.New(slog.NewTextHandler(&log, nil)), "group", func() error {
		var group guard.Group
		for range 3 {
			group.Go(func() { broken(nil) })
		}
		group.Wait()
		return nil
	})
	if !errors.Is(err, guard.ErrPanic) || !strings.Contains(log.String(), "guard_test.broken") {
		t.Errorf("error = %v, log %s", err, log.String())
	}
}
