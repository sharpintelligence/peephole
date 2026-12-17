package runner_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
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
func deliveries(t *testing.T, claim func(http.ResponseWriter), tries *atomic.Int64, answers ...func(http.ResponseWriter)) string {
	t.Helper()
	api := &fakeAPI{offers: 1, claim: claim}
	return serve(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !strings.HasSuffix(request.URL.Path, "/verdict") {
			api.ServeHTTP(writer, request)
			return
		}
		if body, err := io.ReadAll(request.Body); err != nil || !strings.Contains(string(body), storetest.Head) || request.Header.Get("Authorization") != "Bearer peephole_verdict_ONCE" {
			t.Errorf("received %.60q, %v", body, err)
		}
		answers[min(int(tries.Add(1)), len(answers))-1](writer)
	}))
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
			address := deliveries(t, assign(time.Hour), &tries, test.answers...)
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

	const left = 500 * time.Millisecond
	var tries, late atomic.Int64
	busy := refuse(http.StatusServiceUnavailable, review.Busy)
	took, log, err := deliver(t, deliveries(t, nil, &tries, busy), left, hurried)
	if err == nil || !strings.Contains(err.Error(), "busy") || took < left/2 || tries.Load() < 5 || !strings.Contains(log, "wait=4ms") {
		t.Errorf("%d tries in %s, error = %v\n%s", tries.Load(), took, err, log)
	}
	if _, _, err := deliver(t, deliveries(t, nil, &late, recorded), -time.Hour, hurried); err != nil || late.Load() != 1 {
		t.Errorf("a runner whose clock is ahead delivered nothing: %v", err)
	}
}

type unreachable struct{ tries *int }

func (u unreachable) RoundTrip(*http.Request) (*http.Response, error) {
	if *u.tries++; *u.tries > 10000 {
		panic("there is no pause any more")
	}
	return nil, errors.New("connection refused")
}

// TestThePauseStaysAMinute lives through a whole claim on a simulated clock.
func TestThePauseStaysAMinute(t *testing.T) {
	t.Parallel()

	client, err := runner.NewClient("http://peephole.example", runnerToken)
	if err != nil {
		t.Fatal(err)
	}
	tries := 0
	client.SetTransport(unreachable{&tries})
	reviewer, err := runner.New(runner.Options{Client: client, Command: []string{"true"}, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		err := reviewer.Deliver(t.Context(), review.Assignment{ReviewID: 1, ExpiresAt: started.Add(4 * time.Hour)}, nil)
		if took := time.Since(started); err == nil || took < 4*time.Hour-time.Minute || tries < 240 || tries > 260 {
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
		seconds, wait string
		pause, left   time.Duration
	}{
		"longer than the pause":  {"2", "wait=2s", time.Millisecond, time.Hour},
		"shorter than the pause": {"2", "wait=5s", 5 * time.Second, time.Hour},
		"too long":               {"900", "wait=1m0s", time.Millisecond, time.Hour},
		"far too long":           {"9999999999", "wait=1m0s", time.Millisecond, time.Hour},
		"longer than the claim":  {"2", "wait=99", time.Millisecond, 2 * time.Second},
		"negative":               {"-5", "wait=1ms", time.Millisecond, time.Hour},
		"no number":              {"soon", "wait=1ms", time.Millisecond, time.Hour},
		"a pause that is long":   {"", "wait=1m0s", time.Hour, 5 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			var tries atomic.Int64
			reviewer, output := newRunner(t, deliveries(t, nil, &tries, busyFor(test.seconds), recorded), runnerToken, "true", func(options *runner.Options) { options.FirstPause = test.pause })
			err := reviewer.Deliver(ctx, review.Assignment{ReviewID: 1, VerdictToken: "peephole_verdict_ONCE", ExpiresAt: time.Now().Add(test.left)}, []byte(storetest.Head))
			if !strings.Contains(output.String(), test.wait) || (err == nil) != (test.wait == "wait=1ms") {
				t.Errorf("error = %v, log %s", err, output.String())
			}
		})
	}
}

func TestADeliveryWithoutAnAnswerIsRepeated(t *testing.T) {
	t.Parallel()

	var tries atomic.Int64
	silent := func(writer http.ResponseWriter) {
		time.Sleep(300 * time.Millisecond)
		recorded(writer)
	}
	_, log, err := deliver(t, deliveries(t, nil, &tries, silent, recorded), time.Hour, func(options *runner.Options) {
		hurried(options)
		options.AnswerTimeout = 100 * time.Millisecond
	})
	if err != nil || tries.Load() != 2 {
		t.Errorf("%d tries, error = %v\n%s", tries.Load(), err, log)
	}
}

func TestPeepholeIsNotThereYet(t *testing.T) {
	t.Parallel()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	if _, log, err := deliver(t, "http://"+address, 100*time.Millisecond, hurried); err == nil || strings.Count(log, "trying again") < 2 {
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
