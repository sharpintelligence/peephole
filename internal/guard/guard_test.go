package guard_test

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

func TestTheCauseIsLoggedShortAndOnce(t *testing.T) {
	t.Parallel()

	var log bytes.Buffer
	journal := guard.NewJournal(slog.New(slog.NewJSONHandler(&log, nil)))
	fail := func(task, cause string) {
		_ = journal.Call(t.Context(), task, func() error { panic(cause) })
	}
	long := strings.Repeat("stranger ", 1000)
	for _, step := range []struct {
		task, cause string
		full        bool
	}{{"one", long, true}, {"one", long, false}, {"two", long, true}, {"one", "other", true}, {"one", "other", false}} {
		log.Reset()
		fail(step.task, step.cause)
		if text := log.String(); strings.Contains(text, `"stack"`) != step.full || strings.Contains(text, `"cause"`) != step.full || strings.Count(text, "stranger") > 40 || !strings.Contains(text, step.task) {
			t.Errorf("%s: %s", step.task, text)
		}
	}
}

func TestHandler(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		serve   http.HandlerFunc
		want    int
		aborted bool
		logged  bool
	}{
		"fine":   {func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusAccepted) }, http.StatusAccepted, false, false},
		"broken": {func(http.ResponseWriter, *http.Request) { broken(nil) }, http.StatusInternalServerError, false, true},
		"broken after the status": {func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusAccepted)
			broken(nil)
		}, 0, true, true},
		"broken after some text": {func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, `{"reviews":[]}`)
			broken(nil)
		}, 0, true, true},
		"given up on purpose": {func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, 0, true, false},
		"with a deadline": {func(writer http.ResponseWriter, _ *http.Request) {
			if err := http.NewResponseController(writer).SetWriteDeadline(time.Now().Add(time.Minute)); err != nil {
				broken(nil)
			}
		}, http.StatusOK, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var log bytes.Buffer
			server := httptest.NewServer(guard.Handler(slog.New(slog.NewTextHandler(&log, nil)), test.serve))
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			status, err := 0, error(nil)
			if response, failed := server.Client().Do(request); failed != nil {
				err = failed
			} else {
				status = response.StatusCode
				_, err = io.ReadAll(response.Body)
				_ = response.Body.Close()
			}
			server.Close()
			if (err != nil) != test.aborted || !test.aborted && status != test.want || (log.Len() > 0) != test.logged {
				t.Errorf("status %d, error %v, log %s", status, err, log.String())
			}
		})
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
	if !errors.Is(err, guard.ErrPanic) || !strings.Contains(log.String(), "guard_test.broken") || !strings.Contains(log.String(), "cause=\"runtime error: index out of range [7] with length 0\"") {
		t.Errorf("error = %v, log %s", err, log.String())
	}
}
