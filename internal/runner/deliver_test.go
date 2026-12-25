package runner_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/runner"
	"github.com/sharpintelligence/peephole/internal/runnerapi"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func hurried(options *runner.Options) { options.FirstPause = time.Millisecond }

// hangUp ends the connection without an answer, as a process does that is replaced.
func hangUp(http.ResponseWriter) { panic(http.ErrAbortHandler) }

// deliveries answers each try to deliver a verdict with the next of answers,
// and the last one again and again.
func deliveries(t *testing.T, claim func(http.ResponseWriter), tries *atomic.Int64, answers ...func(http.ResponseWriter)) http.Handler {
	t.Helper()
	api := &fakeAPI{offers: 1, claim: claim}
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !strings.HasSuffix(request.URL.Path, "/verdict") {
			api.ServeHTTP(writer, request)
			return
		}
		if body, err := io.ReadAll(request.Body); err != nil || !strings.Contains(string(body), storetest.Head) || request.Header.Get("Authorization") != "Bearer peephole_verdict_ONCE" {
			t.Errorf("received %.60q, %v", body, err)
		}
		answers[min(int(tries.Add(1)), len(answers))-1](writer)
	})
}

func recorded(writer http.ResponseWriter) {
	writer.WriteHeader(http.StatusCreated)
	_, _ = io.WriteString(writer, `{"review_id": 1}`)
}

// cutOff ends the connection in the middle of an answer.
func cutOff(writer http.ResponseWriter) {
	writer.Header().Set("Content-Length", "100")
	recorded(writer)
}

func page(writer http.ResponseWriter) { _, _ = io.WriteString(writer, "<html>please log in</html>") }

func gateway(body string) func(http.ResponseWriter) {
	return func(writer http.ResponseWriter) {
		writer.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(writer, body)
	}
}

func other(body string) func(http.ResponseWriter) {
	return func(writer http.ResponseWriter) {
		writer.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(writer, body)
	}
}

func plain(status int) func(http.ResponseWriter) {
	return func(writer http.ResponseWriter) { writer.WriteHeader(status) }
}

func TestAVerdictIsDeliveredAgain(t *testing.T) {
	t.Parallel()

	busy, outdated := refuse(http.StatusServiceUnavailable, review.Busy), refuse(http.StatusServiceUnavailable, "outdated")
	used := refuse(http.StatusConflict, review.TokenUsed)
	for name, test := range map[string]struct {
		answers []func(http.ResponseWriter)
		tries   int64
		failure string
	}{
		"at once":                          {[]func(http.ResponseWriter){recorded}, 1, ""},
		"peephole is busy":                 {[]func(http.ResponseWriter){busy, busy, recorded}, 3, ""},
		"peephole is replaced":             {[]func(http.ResponseWriter){outdated, hangUp, plain(http.StatusBadGateway), recorded}, 4, ""},
		"an error in peephole":             {[]func(http.ResponseWriter){refuse(http.StatusInternalServerError, review.Internal), recorded}, 2, ""},
		"a proxy that has no peephole":     {[]func(http.ResponseWriter){plain(http.StatusNotFound), plain(http.StatusTooManyRequests), recorded}, 3, ""},
		"a gateway with errors of its own": {[]func(http.ResponseWriter){gateway(`{"error": {"message": "no route"}}`), gateway(`{"error": {"code": "NOT_FOUND"}}`), gateway(`{"error": {"code": 404}}`), recorded}, 4, ""},
		"a 201 of something else":          {[]func(http.ResponseWriter){other(`{}`), other(`{"review_id": 2}`), recorded}, 3, ""},
		"the answer was lost":              {[]func(http.ResponseWriter){hangUp, used}, 2, ""},
		"the answer was cut off":           {[]func(http.ResponseWriter){cutOff, page, used}, 3, ""},
		"the token was used by another":    {[]func(http.ResponseWriter){used}, 1, "token-used"},
		"refused for good":                 {[]func(http.ResponseWriter){refuse(http.StatusUnprocessableEntity, review.Malformed)}, 1, "malformed"},
		"refused for good later":           {[]func(http.ResponseWriter){busy, refuse(http.StatusForbidden, review.TokenExpired)}, 2, "token-expired"},
		"the pull request moved by then":   {[]func(http.ResponseWriter){hangUp, refuse(http.StatusConflict, review.HeadMoved)}, 2, "head-moved"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var tries atomic.Int64
			address := serve(t, deliveries(t, assign(time.Hour), &tries, test.answers...))
			reviewer, output := newRunner(t, address, runnerToken, `cp `+reportFile(t)+` "$PEEPHOLE_VERDICT_FILE"`, hurried)
			err := reviewer.Once(t.Context())
			if tries.Load() != test.tries || (err == nil) != (test.failure == "") || err != nil && !strings.Contains(err.Error(), test.failure) {
				t.Errorf("%d tries, error = %v\n%s", tries.Load(), err, output.String())
			}
			if strings.Contains(output.String(), "SECRET") || strings.Contains(output.String(), "ONCE") {
				t.Errorf("the log holds a token: %s", output.String())
			}
		})
	}
}

// deliver hands a verdict to address whose claim ends after left.
func deliver(t *testing.T, address string, left time.Duration, change func(*runner.Options)) (time.Duration, string, error) {
	t.Helper()
	reviewer, output := newRunner(t, address, runnerToken, "true", change)
	started := time.Now()
	err := reviewer.Deliver(t.Context(), review.Assignment{ReviewID: 1, VerdictToken: "peephole_verdict_ONCE", ExpiresAt: started.Add(left)}, []byte(storetest.Head))
	return time.Since(started), output.String(), err
}

func TestDeliveryEndsWithTheClaim(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const left = 500 * time.Millisecond
		var tries, late atomic.Int64
		busy := refuse(http.StatusServiceUnavailable, review.Busy)
		took, log, err := deliverThrough(t, inMemory(deliveries(t, nil, &tries, busy)), left, time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "busy") || took <= left-time.Millisecond || took > left || tries.Load() < 5 || !strings.Contains(log, "wait=4ms") {
			t.Errorf("%d tries in %s, error = %v\n%s", tries.Load(), took, err, log)
		}
		if _, _, err := deliverThrough(t, inMemory(deliveries(t, nil, &late, recorded)), -time.Hour, time.Millisecond); err != nil || late.Load() != 1 {
			t.Errorf("a runner whose clock is ahead delivered nothing: %v", err)
		}
	})
}

type roundTrip func(*http.Request) (*http.Response, error)

func (r roundTrip) RoundTrip(request *http.Request) (*http.Response, error) { return r(request) }

// inMemory answers with api and without a network, which a simulated clock
// does not wait for. An answer after the end of the request is lost.
func inMemory(api http.Handler) roundTrip {
	return func(request *http.Request) (*http.Response, error) {
		recorder := httptest.NewRecorder()
		api.ServeHTTP(recorder, request)
		if err := request.Context().Err(); err != nil {
			return nil, err
		}
		return recorder.Result(), nil
	}
}

// deliverThrough is deliver without a network, for a simulated clock.
func deliverThrough(t *testing.T, transport http.RoundTripper, left, firstPause time.Duration) (time.Duration, string, error) {
	t.Helper()
	return deliver(t, "http://peephole.example", left, func(options *runner.Options) {
		options.Client.SetTransport(transport)
		options.FirstPause = firstPause
	})
}

// TestThePauseStaysAMinute lives through a whole claim on a simulated clock.
func TestThePauseStaysAMinute(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		tries := 0
		unreachable := roundTrip(func(*http.Request) (*http.Response, error) {
			if tries++; tries > 10000 {
				panic("there is no pause any more")
			}
			return nil, errors.New("connection refused")
		})
		took, _, err := deliverThrough(t, unreachable, 4*time.Hour, 0)
		if err == nil || took < 4*time.Hour-time.Minute || tries < 240 || tries > 260 {
			t.Errorf("%d tries in %s, %v", tries, took, err)
		}
	})
}

func TestPeepholeSaysHowLongToWait(t *testing.T) {
	t.Parallel()

	busyFor := func(seconds string) func(http.ResponseWriter) {
		return func(writer http.ResponseWriter) {
			writer.Header().Set("Retry-After", seconds)
			refuse(http.StatusServiceUnavailable, review.Busy)(writer)
		}
	}
	for name, test := range map[string]struct {
		seconds           string
		wait, pause, left time.Duration
	}{
		"longer than the pause":  {"2", 2 * time.Second, time.Millisecond, time.Hour},
		"shorter than the pause": {"2", 5 * time.Second, 5 * time.Second, time.Hour},
		"too long":               {"900", time.Minute, time.Millisecond, time.Hour},
		"far too long":           {"9999999999", time.Minute, time.Millisecond, time.Hour},
		"longer than the claim":  {"2", time.Second, time.Millisecond, 2 * time.Second},
		"negative":               {"-5", time.Millisecond, time.Millisecond, time.Hour},
		"no number":              {"soon", time.Millisecond, time.Millisecond, time.Hour},
		"a pause that is long":   {"", time.Minute, time.Hour, 5 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				var tries atomic.Int64
				api := deliveries(t, nil, &tries, busyFor(test.seconds), recorded)
				took, log, err := deliverThrough(t, inMemory(api), test.left, test.pause)
				if err != nil || tries.Load() != 2 || took != test.wait || !strings.Contains(log, "wait="+test.wait.String()+"\n") {
					t.Errorf("%d tries in %s, want %s, error = %v, log %s", tries.Load(), took, test.wait, err, log)
				}
			})
		})
	}
}

// TestADeliveryWithoutAnAnswerIsRepeated has a first answer that comes later
// than the runner waits for one.
func TestADeliveryWithoutAnAnswerIsRepeated(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var tries atomic.Int64
		late := func(writer http.ResponseWriter) {
			time.Sleep(time.Minute)
			recorded(writer)
		}
		_, log, err := deliverThrough(t, inMemory(deliveries(t, nil, &tries, late, recorded)), time.Hour, time.Millisecond)
		if err != nil || tries.Load() != 2 || !strings.Contains(log, context.DeadlineExceeded.Error()) {
			t.Errorf("%d tries, error = %v\n%s", tries.Load(), err, log)
		}
	})
}

func TestPeepholeIsNotThereYet(t *testing.T) {
	t.Parallel()

	const nobodyListens = "http://127.0.0.1:1"
	if _, log, err := deliver(t, nobodyListens, 3*time.Second, hurried); err == nil || strings.Count(log, "trying again") < 2 || !strings.Contains(log, "connection refused") {
		t.Errorf("error = %v, log %s", err, log)
	}
}

// TestAHoldSurvivesALostAnswer delivers to the real interface, which records
// the verdict but whose first answer never arrives.
func TestAHoldSurvivesALostAnswer(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	storetest.Offer(t, database, storetest.Snapshot(7))
	_, secret, err := database.CreateRunnerToken(t.Context(), "reference")
	if err != nil {
		t.Fatal(err)
	}
	api := runnerapi.New(runnerapi.Options{
		Store: database, GitHub: openPull{}, Limits: store.ClaimLimits{Lifetime: time.Hour, MaxAttempts: 1, PerRunner: 1}, VerdictLifetime: time.Hour,
		Logger: slog.New(slog.DiscardHandler), Metrics: &metrics.Registry{}, Now: time.Now,
	})
	var tries atomic.Int64
	address := serve(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/verdict") && tries.Add(1) == 1 {
			api.ServeHTTP(httptest.NewRecorder(), request)
			hangUp(writer)
		}
		api.ServeHTTP(writer, request)
	}))
	report := storetest.Report()
	report["recommendation"] = "hold"
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	reviewer, output := newRunner(t, address, secret, `cp `+writeFile(t, encoded)+` "$PEEPHOLE_VERDICT_FILE"`, hurried)
	if err := reviewer.Once(t.Context()); err != nil || tries.Load() != 2 {
		t.Errorf("%d tries, %v\n%s", tries.Load(), err, output.String())
	}
	if verdict, err := database.Verdict(t.Context(), storetest.Snapshot(7).Subject); err != nil || verdict == nil || verdict.Recommendation != review.Hold {
		t.Errorf("verdict = %+v, %v", verdict, err)
	}
	if err := reviewer.Once(t.Context()); !errors.Is(err, runner.ErrNothingToReview) {
		t.Errorf("the review is offered again: %v", err)
	}
}
