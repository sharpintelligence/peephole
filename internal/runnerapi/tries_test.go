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
	"time"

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

func (f *fixture) handler(database runnerapi.Store) http.Handler {
	return runnerapi.New(runnerapi.Options{
		Store: database, GitHub: f.gitHub, VerdictLifetime: time.Hour, Logger: slog.New(slog.DiscardHandler), Metrics: &metrics.Registry{}, Now: time.Now,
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
	handler, asked := f.handler(f.database), 0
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

// TestATryIsGivenBackAfterTheTimeIsUp has a GitHub that answers later than
// peephole may take for a request.
func TestATryIsGivenBackAfterTheTimeIsUp(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	document, err := json.Marshal(storetest.Report())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	asked := false
	f.gitHub.err, f.gitHub.hook = errors.New("too late"), func() { asked = true; <-ctx.Done() }
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("/runner/v1/reviews/%d/verdict", assignment.ReviewID), bytes.NewReader(document))
	request.Header.Set("Authorization", "Bearer "+assignment.VerdictToken)
	f.handler(f.database).ServeHTTP(httptest.NewRecorder(), request)
	if tries := f.count(t, `SELECT submissions FROM review_claims`); !asked || tries != 0 {
		t.Errorf("asked = %t, %d tries are counted", asked, tries)
	}
}

type panickingStore struct{ *store.Store }

func (panickingStore) SubmitVerdict(context.Context, string, int64, review.Report, store.LiveHead, time.Duration) (store.Recorded, error) {
	panic("broken")
}

func TestAPanicUsesUpNoTry(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	f.server = httptest.NewServer(f.handler(panickingStore{f.database}))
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
