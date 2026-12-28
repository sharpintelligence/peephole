package controller_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store"
)

// faultyStore fails one operation and counts the calls of each.
type faultyStore struct {
	controller.Store
	failing string
	acquire int
	calls   map[string]int
}

func (f *faultyStore) outcome(name string) error {
	f.calls[name]++
	if name == f.failing {
		return errDown
	}
	return nil
}

func (f *faultyStore) Acquire(ctx context.Context, name, owner string, duration time.Duration) (store.Lease, bool, error) {
	f.calls["acquire"]++
	if f.calls["acquire"] == f.acquire {
		if f.failing == "moved" {
			return store.Lease{}, false, nil
		}
		return store.Lease{}, false, errDown
	}
	return f.Store.Acquire(ctx, name, owner, duration)
}

func (f *faultyStore) Observe(ctx context.Context, update facts.Update, answer facts.Observation) error {
	if err := f.outcome("observe"); err != nil {
		return err
	}
	return f.Store.Observe(ctx, update, answer)
}

func (f *faultyStore) Sightings(ctx context.Context, update facts.Update) (facts.Sightings, error) {
	if err := f.outcome("sightings"); err != nil {
		return facts.Sightings{}, err
	}
	return f.Store.Sightings(ctx, update)
}

func (f *faultyStore) StillGone(ctx context.Context, update facts.Update) (bool, error) {
	if err := f.outcome("still gone"); err != nil {
		return false, err
	}
	return f.Store.StillGone(ctx, update)
}

func (f *faultyStore) FilesReturnedAt(ctx context.Context, update facts.Update) (time.Time, error) {
	if err := f.outcome("files returned"); err != nil {
		return time.Time{}, err
	}
	return f.Store.FilesReturnedAt(ctx, update)
}

func (f *faultyStore) DateTags(ctx context.Context, update facts.Update, line []string, age time.Duration) (map[string]facts.TagDates, error) {
	if err := f.outcome("newer tags"); err != nil {
		return nil, err
	}
	return f.Store.DateTags(ctx, update, line, age)
}

func (f *faultyStore) SaveSnapshot(ctx context.Context, lease store.Lease, snapshot facts.Snapshot) (store.Comment, error) {
	if err := f.outcome("snapshot"); err != nil {
		return store.Comment{}, err
	}
	return f.Store.SaveSnapshot(ctx, lease, snapshot)
}

func (f *faultyStore) LastFailed(ctx context.Context, subject facts.Subject) (bool, error) {
	if err := f.outcome("last"); err != nil {
		return false, err
	}
	return f.Store.LastFailed(ctx, subject)
}

func (f *faultyStore) NoteFailures(ctx context.Context, lease store.Lease, subject facts.Subject, failed []facts.FailedStep, at time.Time) (facts.Failing, error) {
	if err := f.outcome("failures"); err != nil {
		return facts.Failing{}, err
	}
	return f.Store.NoteFailures(ctx, lease, subject, failed, at)
}

func (f *faultyStore) CloseMissing(ctx context.Context, lease store.Lease, repository string, open []int) error {
	if err := f.outcome("close"); err != nil {
		return err
	}
	return f.Store.CloseMissing(ctx, lease, repository, open)
}

func (f *faultyStore) Record(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot, build string) (int64, bool, error) {
	if err := f.outcome("record"); err != nil {
		return 0, false, err
	}
	return f.Store.Record(ctx, lease, decision, snapshot, build)
}

func (f *faultyStore) SaveComment(ctx context.Context, lease store.Lease, subject facts.Subject, comment store.Comment) error {
	if err := f.outcome("comment"); err != nil {
		return err
	}
	return f.Store.SaveComment(ctx, lease, subject, comment)
}

func TestAStoreThatFailsStopsTheWorkAtOnce(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		acquire         int
		after           []string
		reads, comments int
		recorded        int
	}{
		"close":      {after: []string{"snapshot", "record", "comment"}},
		"still gone": {after: []string{"sightings", "snapshot", "record", "comment"}, reads: 1},
		"sightings":  {after: []string{"snapshot", "record", "comment"}, reads: 1},
		"snapshot":   {after: []string{"record", "comment"}, reads: 2},
		"last":       {after: []string{"record", "comment"}, reads: 2},
		"failures":   {reads: 2, comments: 1, recorded: 1},
		"record":     {after: []string{"comment"}, reads: 2},
		"comment":    {reads: 2, comments: 1, recorded: 1},
		"lease":      {acquire: 2, after: []string{"snapshot", "record", "comment"}},
		"newer tags": {after: []string{"snapshot", "record", "comment"}, reads: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			faulty := &faultyStore{Store: f.options.Store, failing: name, acquire: test.acquire, calls: map[string]int{}}
			f.options.Store = faulty
			if err := controller.New(f.options).Poll(t.Context()); !errors.Is(err, errDown) {
				t.Errorf("error = %v", err)
			}
			for _, later := range test.after {
				if faulty.calls[later] != 0 {
					t.Errorf("%s was still called", later)
				}
			}
			if f.gitHub.reads != test.reads || f.gitHub.created != test.comments || len(f.decisions(t)) != test.recorded {
				t.Errorf("%d reads, %d comments, %d decisions", f.gitHub.reads, f.gitHub.created, len(f.decisions(t)))
			}
		})
	}
}

func TestALeaseThatMovedStopsTheRepository(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.twoPulls()
	faulty := &faultyStore{Store: f.options.Store, failing: "moved", acquire: 2, calls: map[string]int{}}
	f.options.Store = faulty
	if err := controller.New(f.options).Poll(t.Context()); !errors.Is(err, store.ErrLeaseLost) || f.gitHub.reads != 0 || faulty.calls["acquire"] != 2 {
		t.Errorf("error = %v after %d reads and %d claims", err, f.gitHub.reads, faulty.calls["acquire"])
	}
}

func (f *fixture) twoPulls() {
	second := f.gitHub.pulls[0]
	second.Number = 9
	f.gitHub.pulls = append(f.gitHub.pulls, second)
}

func TestWhatStopsARepositoryAndWhatStopsAll(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		err          error
		reads, lists int
	}{
		"rate limit":       {&github.RateLimitError{Until: time.Now().Add(time.Hour)}, 1, 1},
		"no credentials":   {github.ErrCredentials, 2, 2},
		"one pull request": {errDown, 4, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			f.twoPulls()
			f.options.Repositories = []string{repository, "acme/second"}
			f.gitHub.failures["read"], f.gitHub.failures["reread"] = test.err, test.err
			if err := controller.New(f.options).Poll(t.Context()); !errors.Is(err, test.err) || f.gitHub.reads != test.reads || f.gitHub.lists != test.lists {
				t.Errorf("error = %v after %d reads of pull requests and %d lists, want %d and %d", err, f.gitHub.reads, f.gitHub.lists, test.reads, test.lists)
			}
		})
	}
}

func TestAFailureThatCannotBeExplainedIsLogged(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	var log lockedLog
	f.options.Logger = slog.New(slog.NewTextHandler(&log, nil))
	f.gitHub.checks[0].State = facts.CheckFailed
	f.gitHub.failures["checks"] = fmt.Errorf("%w: %w", github.ErrUnexplained, errDown)
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	decisions := f.decisions(t)
	if len(decisions) != 1 {
		t.Fatalf("decisions = %+v, want one", decisions)
	}
	if codes := decisions[0].codes; codes != "check-failed check-missing soaking verdict-missing" {
		t.Errorf("decision = %+v", decisions[0])
	}
	if text := log.text.String(); !strings.Contains(text, `level=WARN msg="failed checks are not explained" repository=acme/shop`) || !strings.Contains(text, errDown.Error()) {
		t.Errorf("log:\n%s", text)
	}
}

func TestALimitWhileAFailureIsExplainedLeavesNoDecision(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	limited := &github.RateLimitError{Until: time.Now().Add(time.Hour)}
	f.gitHub.failures["checks"] = fmt.Errorf("%w: %w", github.ErrUnexplained, limited)
	if err := controller.New(f.options).Poll(t.Context()); !errors.Is(err, limited) || len(f.decisions(t)) != 0 {
		t.Errorf("error = %v, decisions = %+v", err, f.decisions(t))
	}
}

func TestCredentialsThatFailMidwayLeaveNoDecision(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.gitHub.failures["checks"] = github.ErrCredentials
	if err := controller.New(f.options).Poll(t.Context()); !errors.Is(err, github.ErrCredentials) || len(f.decisions(t)) != 0 {
		t.Errorf("error = %v, decisions = %+v", err, f.decisions(t))
	}
}

func TestCancelledWorkLeavesNoDecision(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	f.gitHub.failures["compare"] = errDown
	f.gitHub.afterRead = func(int, *github.PullRequest) { cancel() }
	if err := controller.New(f.options).Poll(ctx); !errors.Is(err, errDown) || f.gitHub.reads != 1 || len(f.decisions(t)) != 0 {
		t.Errorf("error = %v after %d reads", err, f.gitHub.reads)
	}
}

type lockedLog struct {
	mutex sync.Mutex
	text  bytes.Buffer
}

func (l *lockedLog) Write(data []byte) (int, error) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return l.text.Write(data)
}

func TestLogAndMetricsOfAQuietPoll(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	var log lockedLog
	f.options.Logger = slog.New(slog.NewTextHandler(&log, nil))
	watcher := controller.New(f.options)
	for range 2 {
		if err := watcher.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if text := log.text.String(); strings.Count(text, "\n") != 1 || !strings.Contains(text, "msg=decided") {
		t.Errorf("log of two polls with one decision:\n%s", text)
	}
	recorder := httptest.NewRecorder()
	f.registry.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if !strings.Contains(recorder.Body.String(), `peephole_decisions_recorded_total{outcome="hold"} 1`+"\n") {
		t.Errorf("metrics:\n%s", recorder.Body.String())
	}
}

func TestAnIdleReplicaReportsNoSuccessfulPoll(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	if _, held, err := f.options.Store.Acquire(t.Context(), "repository:"+repository, "other", time.Hour); err != nil || !held {
		t.Fatal(err)
	}
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	f.registry.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if text := recorder.Body.String(); strings.Contains(text, "peephole_last_successful_poll_timestamp_seconds{") || !strings.Contains(text, `result="held-elsewhere"} 1`) {
		t.Errorf("metrics:\n%s", text)
	}
}

// TestAReplicaKeepsTheTimeOfItsLastPoll is what an alert sees when no replica
// polls successfully any more.
func TestAReplicaKeepsTheTimeOfItsLastPoll(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	watcher := controller.New(f.options)
	if err := watcher.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := f.database.Release(t.Context(), store.Lease{Name: "repository:" + repository, Owner: f.options.Owner}); err != nil {
		t.Fatal(err)
	}
	if _, held, err := f.database.Acquire(t.Context(), "repository:"+repository, "other", time.Hour); err != nil || !held {
		t.Fatal(err)
	}
	if err := watcher.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	f.registry.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if text := recorder.Body.String(); !strings.Contains(text, "peephole_last_successful_poll_timestamp_seconds{") || !strings.Contains(text, `result="held-elsewhere"} 1`) {
		t.Errorf("metrics:\n%s", text)
	}
}

func TestLeasesThatCannotBeReleasedAreLogged(t *testing.T) {
	t.Parallel()

	for drop, want := range map[bool]int{false: 0, true: 1} {
		f := newFixture(t)
		var log lockedLog
		f.options.Logger = slog.New(slog.NewTextHandler(&log, nil))
		ctx, cancel := context.WithCancel(t.Context())
		f.gitHub.afterRead = func(reads int, _ *github.PullRequest) {
			if reads == 2 {
				cancel()
			}
		}
		if drop {
			f.options.Store = &failingRelease{f.options.Store}
		}
		controller.New(f.options).Run(ctx)
		if got := strings.Count(log.text.String(), "lease not released"); got != want {
			t.Errorf("%d messages, want %d:\n%s", got, want, log.text.String())
		}
	}
}

type failingRelease struct{ controller.Store }

func (failingRelease) Release(context.Context, store.Lease) error { return errDown }

func TestContentThatCannotBeReadIsNamed(t *testing.T) {
	t.Parallel()

	for _, commit := range []string{"fork", head} {
		f := newFixture(t)
		f.gitHub.failures["content "+commit] = errDown
		if err := controller.New(f.options).Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		var incomplete string
		if err := f.pool.QueryRow(t.Context(), `SELECT facts->>'incomplete' FROM decisions`).Scan(&incomplete); err != nil || incomplete != `["commits and files could not be read in full"]` {
			t.Errorf("%s: %s, %v", commit, incomplete, err)
		}
	}
}

func TestOnlyReadableFilesAreFetched(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.gitHub.comparison.Files = []change.File{{Path: "go.mod", Status: "modified"}, {Path: "new.yaml", Status: "added"}}
	if err := controller.New(f.options).Poll(t.Context()); err != nil || f.gitHub.contentReads != 0 {
		t.Errorf("%d reads, %v", f.gitHub.contentReads, err)
	}
}
