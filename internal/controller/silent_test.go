package controller_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const clocksDiffer = time.Minute

func (f *fixture) exported(t *testing.T) string {
	t.Helper()
	answer := httptest.NewRecorder()
	f.registry.ServeHTTP(answer, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	return answer.Body.String()
}

func TestReviewsThatKeepEndingWithoutAVerdictAreTold(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.options.Verdicts, f.options.MaxAttempts = f.database, 3
	f.options.Now = func() time.Time { return time.Now().Add(clocksDiffer) }
	f.soaked(t)
	f.registry = &metrics.Registry{}
	f.options.Metrics = f.registry
	watcher := controller.New(f.options)
	poll := func(wantSilent bool) {
		t.Helper()
		if err := watcher.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		metric := `peephole_reviews_without_verdict{repository="` + repository + `"} `
		if isTold := strings.Contains(f.gitHub.comments[101], "without one: 3, the first on "); isTold != wantSilent || strings.Contains(f.exported(t), metric+"1\n") != wantSilent || strings.Contains(f.exported(t), metric+"0\n") == wantSilent {
			t.Errorf("want told = %t:\n%s\n%s", wantSilent, f.gitHub.comments[101], f.exported(t))
		}
	}
	subject := facts.Subject{Repository: repository, Number: 7, HeadSHA: head, BaseBranch: "main"}
	lease := store.Lease{Name: store.RepositoryLease + repository, Owner: f.options.Owner}
	if err := f.database.AddReview(t.Context(), lease, facts.Snapshot{Subject: subject, Pushes: f.gitHub.pushes}, store.Prepared{}); err != nil {
		t.Fatal(err)
	}
	runner, _, err := f.database.CreateRunnerToken(t.Context(), "runner")
	if err != nil {
		t.Fatal(err)
	}
	claim := func() review.Assignment {
		t.Helper()
		assignment, err := f.database.Claim(t.Context(), runner.ID, 1, store.ClaimLimits{Lifetime: time.Hour, MaxAttempts: 9, PerRunner: 1})
		if err != nil {
			t.Fatal(err)
		}
		return assignment
	}
	for range 2 {
		claim()
		storetest.ExpireClaims(t, f.pool)
	}
	poll(false)
	before := f.latest(t)
	claim()
	storetest.ExpireClaims(t, f.pool)
	logged := len(f.decisions(t))
	poll(true)
	if len(f.decisions(t)) != logged || f.latest(t).outcome != before.outcome || f.latest(t).codes != before.codes {
		t.Errorf("decisions = %+v: claims without a verdict are no new decision", f.decisions(t))
	}
	report := review.Report{HeadSHA: head, Recommendation: review.Approve, Model: "test", Risk: review.LowRisk}
	if _, err := f.database.SubmitVerdict(t.Context(), claim().VerdictToken, 1, report, store.LiveHead{HeadSHA: head, BaseBranch: "main", Open: true}, time.Hour); err != nil {
		t.Fatal(err)
	}
	poll(false)
}

func TestClaimsMatterOnlyToAnUpdateThatWaitsForAVerdict(t *testing.T) {
	t.Parallel()

	for name, state := range map[string]facts.CheckState{"waits": facts.CheckPassed, "failed its checks": facts.CheckFailed} {
		f := newFixture(t)
		f.soaked(t)
		f.gitHub.checks[0].State = state
		f.options.Store = silentStore{Store: f.database}
		if err := controller.New(f.options).Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if isTold := strings.Contains(f.gitHub.comments[101], "No verdict from a reviewer"); isTold != (state == facts.CheckPassed) {
			t.Errorf("%s: told = %t", name, isTold)
		}
	}
}

func TestADecisionStandsWhenClaimsCannotBeCounted(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.soaked(t)
	f.options.Store = silentStore{Store: f.database, err: errDown}
	logged := len(f.decisions(t))
	if err := controller.New(f.options).Poll(t.Context()); !errors.Is(err, errDown) || len(f.decisions(t)) != logged+1 || f.latest(t).outcome != policy.Hold {
		t.Errorf("error = %v, decisions = %+v", err, f.decisions(t))
	}
}

func TestAReplicaWithoutTheLeaseExportsNothingAboutTheRepository(t *testing.T) {
	t.Parallel()

	const about = `{repository="` + repository + `"`
	f := newFixture(t)
	f.soaked(t)
	f.registry = &metrics.Registry{}
	f.options.Metrics, f.options.Store = f.registry, silentStore{Store: f.database}
	first := controller.New(f.options)
	other := f.options
	other.Owner, other.Metrics, other.Store = "other", &metrics.Registry{}, f.database
	second := controller.New(other)
	exports := func(when string, want bool) {
		t.Helper()
		for _, name := range []string{"peephole_reviews_without_verdict", "peephole_pull_requests"} {
			if strings.Contains(f.exported(t), name+about) != want {
				t.Errorf("%s: want %s = %t in\n%s", when, name, want, f.exported(t))
			}
		}
	}
	poll := func(replica *controller.Controller) {
		t.Helper()
		if err := replica.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	poll(first)
	exports("with the lease", true)
	if err := f.database.Release(t.Context(), store.Lease{Name: store.RepositoryLease + repository, Owner: f.options.Owner}); err != nil {
		t.Fatal(err)
	}
	poll(second)
	poll(first)
	exports("after another replica took over", false)
	if err := f.database.Release(t.Context(), store.Lease{Name: store.RepositoryLease + repository, Owner: "other"}); err != nil {
		t.Fatal(err)
	}
	poll(first)
	exports("with the lease again", true)
	for failing, acquire := range map[string]int{"moved": 2, "down": 1} {
		f.options.Store = &faultyStore{Store: silentStore{Store: f.database}, failing: failing, acquire: acquire, calls: map[string]int{}}
		f.registry = &metrics.Registry{}
		f.options.Metrics = f.registry
		losing := controller.New(f.options)
		f.options.Store.(*faultyStore).acquire = 0
		poll(losing)
		exports("before "+failing, true)
		f.options.Store.(*faultyStore).acquire, f.options.Store.(*faultyStore).calls["acquire"] = acquire, 0
		if err := losing.Poll(t.Context()); err == nil {
			t.Error("want an error")
		}
		exports("after "+failing, false)
	}
}

func TestTheNoticeStaysWhileClaimsCannotBeCounted(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.soaked(t)
	f.registry = &metrics.Registry{}
	claims := &silentStore{Store: f.database}
	f.options.Metrics, f.options.Store = f.registry, claims
	watcher := controller.New(f.options)
	if err := watcher.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	told, updated := f.gitHub.comments[101], f.gitHub.updated
	claims.err = errDown
	if err := watcher.Poll(t.Context()); !errors.Is(err, errDown) {
		t.Errorf("error = %v", err)
	}
	if !strings.Contains(told, "No verdict from a reviewer") || f.gitHub.comments[101] != told || f.gitHub.updated != updated {
		t.Errorf("the comment changed to\n%s", f.gitHub.comments[101])
	}
	if metric := `peephole_reviews_without_verdict{repository="` + repository + `"} 1`; !strings.Contains(f.exported(t), metric) {
		t.Errorf("want %s in\n%s", metric, f.exported(t))
	}
}

type silentStore struct {
	controller.Store

	err error
}

func (s silentStore) Unanswered(_ context.Context, _ facts.Subject, at time.Time) (review.Unanswered, error) {
	if s.err != nil {
		return review.Unanswered{}, s.err
	}
	return review.Unanswered{Claims: 3, Since: at}, nil
}
