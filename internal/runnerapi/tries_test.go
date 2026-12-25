package runnerapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/runnerapi"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const patience = 12

func heldReport() map[string]any {
	report := storetest.Report()
	report["recommendation"] = "hold"
	return report
}

func newHandler(database runnerapi.Store, gitHub runnerapi.GitHub) http.Handler {
	return runnerapi.New(runnerapi.Options{
		Store: database, GitHub: gitHub, VerdictLifetime: time.Hour, Logger: slog.New(slog.DiscardHandler), Metrics: &metrics.Registry{}, Now: time.Now,
	})
}

func TestHangingUpUsesUpATry(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	document, err := json.Marshal(storetest.Report())
	if err != nil {
		t.Fatal(err)
	}
	handler, asked := newHandler(f.database, f.gitHub), 0
	for range patience {
		ctx, hangUp := context.WithCancel(t.Context())
		f.gitHub.err, f.gitHub.hook = errors.New("the caller has gone"), func() { asked++; hangUp() }
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("/runner/v1/reviews/%d/verdict", assignment.ReviewID), bytes.NewReader(document))
		request.Header.Set("Authorization", "Bearer "+assignment.VerdictToken)
		handler.ServeHTTP(httptest.NewRecorder(), request)
		hangUp()
	}
	if asked != 10 {
		t.Errorf("GitHub was asked %d times, want once for each try of the claim", asked)
	}
}

func TestAFailureOfPeepholeUsesUpNoTry(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	f.execute(t, `ALTER TABLE verdicts ADD CONSTRAINT broken CHECK (false) NOT VALID`)
	for range patience {
		f.wantRefused(t, f.submit(t, assignment.ReviewID, assignment.VerdictToken, heldReport()), http.StatusInternalServerError, review.Internal)
	}
	f.execute(t, `ALTER TABLE verdicts DROP CONSTRAINT broken`)
	if answer := f.submit(t, assignment.ReviewID, assignment.VerdictToken, heldReport()); answer.status != http.StatusCreated {
		t.Errorf("after the repair: %d %s", answer.status, answer.body)
	}
}

// countingStore has one open claim and counts its tries in memory, because a
// simulated clock does not wait for a database.
type countingStore struct {
	runnerapi.Store
	counted, returned int
}

func (*countingStore) CheckVerdictToken(context.Context, string, int64) (store.OpenClaim, error) {
	return store.OpenClaim{
		Subject: facts.Subject{HeadSHA: storetest.Head},
		Asked:   []review.Question{review.ShouldExist, review.Migrations, review.BreakingChanges, review.CompanionPins},
	}, nil
}

func (c *countingStore) CountSubmission(ctx context.Context, _ string) error {
	c.counted++
	return ctx.Err()
}

func (c *countingStore) ReturnSubmission(ctx context.Context, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.returned++
	return nil
}

// silentGitHub never answers.
type silentGitHub struct{}

func (silentGitHub) PullRequest(ctx context.Context, _ string, _ int) (github.PullRequest, error) {
	<-ctx.Done()
	return github.PullRequest{}, ctx.Err()
}

// TestATryIsGivenBackAfterTheTimeIsUp uses up the time that peephole takes for
// a request, on a simulated clock.
func TestATryIsGivenBackAfterTheTimeIsUp(t *testing.T) {
	t.Parallel()

	document, err := json.Marshal(storetest.Report())
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		database, recorder, started := &countingStore{}, httptest.NewRecorder(), time.Now()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/runner/v1/reviews/1/verdict", bytes.NewReader(document))
		request.Header.Set("Authorization", "Bearer peephole_verdict_ONCE")
		newHandler(database, silentGitHub{}).ServeHTTP(recorder, request)
		if took := time.Since(started); took != time.Minute || recorder.Code != http.StatusServiceUnavailable {
			t.Errorf("answered %d %s after %s", recorder.Code, recorder.Body.String(), took)
		}
		if database.counted != 1 || database.returned != 1 {
			t.Errorf("%d tries counted, %d given back", database.counted, database.returned)
		}
	})
}

type panickingStore struct{ *store.Store }

func (panickingStore) SubmitVerdict(context.Context, string, int64, review.Report, store.LiveHead, time.Duration) (store.Recorded, error) {
	panic("broken")
}

func TestAPanicUsesUpNoTry(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	f.server = httptest.NewServer(newHandler(panickingStore{f.database}, f.gitHub))
	t.Cleanup(f.server.Close)
	f.wantRefused(t, f.submit(t, assignment.ReviewID, assignment.VerdictToken, heldReport()), http.StatusInternalServerError, review.Internal)
	if tries := f.count(t, `SELECT submissions FROM review_claims`); tries != 0 {
		t.Errorf("%d tries are counted", tries)
	}
}

func TestTimesAreInUTC(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	claimed := f.call(t, http.MethodPost, fmt.Sprintf("reviews/%d/claim", f.offers(t, f.token)[0].ID), f.token, nil)
	var answer struct {
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(claimed.body, &answer); err != nil || !strings.HasSuffix(answer.ExpiresAt, "Z") {
		t.Errorf("expires_at = %q, %v", answer.ExpiresAt, err)
	}
}
