package controller_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guard"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

// approvable is a fixture whose pull request is approved at the next poll.
func approvable(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.options.Verdicts = verdicts{recommendation: review.Approve}
	f.soaked(t)
	return f
}

func outcomesOf(entries []logged) string {
	var found []string
	for _, entry := range entries {
		found = append(found, string(entry.outcome)+" "+entry.codes)
	}
	return strings.Join(found, ", ")
}

// alwaysBroken cannot even withdraw a review.
type alwaysBroken struct{}

func (alwaysBroken) Offer(context.Context, store.Lease, policy.Decision, facts.Snapshot) (policy.Decision, error) {
	panic("the stored review cannot be read")
}

func TestTheHoldDoesNotNeedTheReviewToBeWithdrawn(t *testing.T) {
	t.Parallel()

	f := approvable(t)
	if err := controller.New(f.options).Poll(t.Context()); err != nil || f.latest(t).outcome != policy.Merge {
		t.Fatalf("before: %v, %+v", err, f.latest(t))
	}
	before := len(f.decisions(t))
	f.options.Reviews = alwaysBroken{}
	watcher := controller.New(f.options)
	for range 2 {
		if err := watcher.Poll(t.Context()); !errors.Is(err, guard.ErrPanic) || !strings.Contains(err.Error(), "withdraw the review") {
			t.Errorf("error = %v", err)
		}
	}
	if got := outcomesOf(f.decisions(t)[before:]); got != "hold internal-error" || !strings.Contains(f.gitHub.comments[101], "### peephole: hold") {
		t.Errorf("decisions %q, comment %.60q", got, f.gitHub.comments[101])
	}
}

// TestABrokenReviewKeepsItsFacts has a review that waits. If it cannot be
// withdrawn, whoever claims it must not get a bundle without facts.
func TestABrokenReviewKeepsItsFacts(t *testing.T) {
	t.Parallel()

	f := approvable(t)
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshots := func() (updates int) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), `SELECT jsonb_array_length(snapshot->'updates') FROM heads`).Scan(&updates); err != nil {
			t.Fatal(err)
		}
		return updates
	}
	if snapshots() != 1 {
		t.Fatal("no facts are stored")
	}
	f.options.Reviews = alwaysBroken{}
	if err := controller.New(f.options).Poll(t.Context()); !errors.Is(err, guard.ErrPanic) || snapshots() != 1 {
		t.Errorf("error = %v, %d updates are stored", err, snapshots())
	}
}

// publishing breaks on the comment of an approval.
type publishing struct {
	*fakeGitHub
	err error
}

func (p *publishing) fail(text string) error {
	if !strings.Contains(text, "### peephole: safe to merge") {
		return nil
	}
	if p.err == nil {
		panic("publishing")
	}
	return p.err
}

func (p *publishing) UpdateComment(ctx context.Context, name string, id int64, text string) error {
	if err := p.fail(text); err != nil {
		return err
	}
	return p.fakeGitHub.UpdateComment(ctx, name, id, text)
}

func TestACommentThatCannotBePublishedChangesNoDecision(t *testing.T) {
	t.Parallel()

	for name, broken := range map[string]*publishing{"panic": {}, "error": {err: errDown}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := approvable(t)
			before, updates := len(f.decisions(t)), f.gitHub.updated
			broken.fakeGitHub = f.gitHub
			f.options.GitHub = broken
			watcher := controller.New(f.options)
			const polls = 4
			for range polls {
				if err := watcher.Poll(t.Context()); err == nil {
					t.Error("the failure is not reported")
				}
			}
			if got := outcomesOf(f.decisions(t)[before:]); got != strings.TrimSuffix(strings.Repeat("merge , ", polls), ", ") || f.gitHub.updated != updates {
				t.Errorf("decisions %q after %d edits", got, f.gitHub.updated-updates)
			}
			f.options.GitHub = f.gitHub
			if err := controller.New(f.options).Poll(t.Context()); err != nil || !strings.Contains(f.gitHub.comments[101], "safe to merge") {
				t.Errorf("after the repair: %v, %.60q", err, f.gitHub.comments[101])
			}
		})
	}
}

// recording breaks when an approval is written, before or after it is stored.
type recording struct {
	*store.Store
	broken *bool
	after  bool
}

func (r recording) Record(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot, build string) (int64, bool, error) {
	if !*r.broken || decision.Outcome != policy.Merge {
		return r.Store.Record(ctx, lease, decision, snapshot, build)
	}
	if r.after {
		_, _, _ = r.Store.Record(ctx, lease, decision, snapshot, build)
	}
	panic("recording")
}

func TestApprovalAndHoldNeverAlternate(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		after bool
		want  string
	}{
		"before it is stored": {false, "hold internal-error, hold recovering, merge "},
		"after it is stored":  {true, "merge , hold internal-error, hold recovering, merge "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := approvable(t)
			before, broken := len(f.decisions(t)), true
			f.options.Store = recording{f.database, &broken, test.after}
			watcher := controller.New(f.options)
			if err := watcher.Poll(t.Context()); !errors.Is(err, guard.ErrPanic) {
				t.Errorf("error = %v", err)
			}
			broken = false
			for range 2 {
				if err := watcher.Poll(t.Context()); err != nil {
					t.Errorf("a poll without a panic: %v", err)
				}
			}
			if got := outcomesOf(f.decisions(t)[before:]); got != test.want {
				t.Errorf("decisions %q, want %q", got, test.want)
			}
		})
	}
}

func TestAPanicIsRememberedAcrossARestart(t *testing.T) {
	t.Parallel()

	f := approvable(t)
	broken := brittle{offers: &offers{}, enriching: true}
	f.options.Enrichers = []controller.Enricher{broken}
	_ = controller.New(f.options).Poll(t.Context())
	before := len(f.decisions(t))
	f.options.Enrichers = []controller.Enricher{scan{}}
	for range 2 {
		if err := controller.New(f.options).Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if got := outcomesOf(f.decisions(t)[before:]); got != "hold recovering, merge " {
		t.Errorf("decisions %q", got)
	}
}

// TestTheHoldComesFirst has nothing that can be asked after the panic.
func TestTheHoldComesFirst(t *testing.T) {
	t.Parallel()

	f := approvable(t)
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	before := len(f.decisions(t))
	f.options.GitHub, f.options.Reviews = unreadable{f.gitHub}, alwaysBroken{}
	if err := controller.New(f.options).Poll(t.Context()); !errors.Is(err, guard.ErrPanic) {
		t.Errorf("error = %v", err)
	}
	if got := outcomesOf(f.decisions(t)[before:]); got != "hold internal-error" {
		t.Errorf("decisions %q", got)
	}
}

func TestTheSameCauseIsLoggedInFullOnce(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	log := &bytes.Buffer{}
	f.options.Logger, f.options.Enrichers = slog.New(slog.NewJSONHandler(log, nil)), []controller.Enricher{brittle{offers: &offers{}, enriching: true}}
	watcher := controller.New(f.options)
	for range 3 {
		_ = watcher.Poll(t.Context())
	}
	if text := log.String(); strings.Count(text, `"stack"`) != 1 || strings.Count(text, `"msg":"panic`) != 3 {
		t.Errorf("log = %s", text)
	}
}

// forgetful cannot record the first hold.
type forgetful struct {
	*store.Store
	failures *int
}

func (s forgetful) Record(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot, build string) (int64, bool, error) {
	if *s.failures > 0 && decision.Outcome == policy.Hold {
		*s.failures--
		return 0, false, errDown
	}
	return s.Store.Record(ctx, lease, decision, snapshot, build)
}

func TestAPanicIsRememberedWithoutItsHold(t *testing.T) {
	t.Parallel()

	f := approvable(t)
	failures, part := 1, &brittle{offers: &offers{}, enriching: true}
	before := len(f.decisions(t))
	f.options.Store, f.options.Enrichers = forgetful{f.database, &failures}, []controller.Enricher{part}
	watcher := controller.New(f.options)
	if err := watcher.Poll(t.Context()); !errors.Is(err, errDown) || strings.Contains(f.gitHub.comments[101], "Decision 0,") || len(f.decisions(t)) != before {
		t.Fatalf("error = %v, %d decisions", err, len(f.decisions(t))-before)
	}
	part.enriching = false
	for range 2 {
		if err := watcher.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if got := outcomesOf(f.decisions(t)[before:]); got != "hold recovering, merge " {
		t.Errorf("decisions %q", got)
	}
}

// witness writes down in which order a pull request is held.
type witness struct {
	*store.Store
	*offers
	steps *[]string
}

func (w witness) Record(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot, build string) (int64, bool, error) {
	*w.steps = append(*w.steps, "record")
	return w.Store.Record(ctx, lease, decision, snapshot, build)
}

func (w witness) SaveSnapshot(ctx context.Context, lease store.Lease, snapshot facts.Snapshot) (store.Comment, error) {
	*w.steps = append(*w.steps, "replace the facts")
	return w.Store.SaveSnapshot(ctx, lease, snapshot)
}

func (w witness) Offer(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot) (policy.Decision, error) {
	*w.steps = append(*w.steps, "withdraw the review")
	return w.offers.Offer(ctx, lease, decision, snapshot)
}

func TestTheStepsOfAHold(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	var steps []string
	seen := witness{f.database, &offers{}, &steps}
	f.options.Store, f.options.Reviews, f.options.Enrichers = seen, seen, []controller.Enricher{brittle{offers: &offers{}, enriching: true}}
	_ = controller.New(f.options).Poll(t.Context())
	var fresh bool
	if err := f.pool.QueryRow(t.Context(), `SELECT collected_at > '2020-01-01' FROM heads`).Scan(&fresh); err != nil || !fresh {
		t.Errorf("the facts have no date: %v", err)
	}
	if got := strings.Join(steps, ", "); got != "record, withdraw the review, replace the facts" {
		t.Errorf("steps: %s", got)
	}
}

// TestNoCommentThatCannotBeRemembered has a pull request that was never
// stored: a comment on it would be repeated at every poll.
func TestNoCommentThatCannotBeRemembered(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.options.GitHub, f.options.Reviews = unreadable{f.gitHub}, alwaysBroken{}
	_ = controller.New(f.options).Poll(t.Context())
	if got := outcomesOf(f.decisions(t)); got != "hold internal-error" || f.gitHub.created != 0 {
		t.Errorf("decisions %q, %d comments", got, f.gitHub.created)
	}
}

func TestABrokenPublicationLeavesTheOtherPullRequests(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.twoPulls()
	f.options.GitHub = silent{f.gitHub}
	if err := controller.New(f.options).Poll(t.Context()); !errors.Is(err, guard.ErrPanic) || len(f.decisions(t)) != 2 {
		t.Errorf("error = %v, %d decisions", err, len(f.decisions(t)))
	}
}

// silent breaks on every new comment.
type silent struct{ *fakeGitHub }

func (silent) CreateComment(context.Context, string, int, string) (int64, error) { panic("comment") }

func TestTheHoldIsForTheCommitThatWasExamined(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.options.Reviews = alwaysBroken{}
	pushed := strings.Repeat("9", 40)
	f.gitHub.afterRead = func(_ int, pull *github.PullRequest) { pull.HeadSHA = pushed }
	_ = controller.New(f.options).Poll(t.Context())
	var head string
	if err := f.pool.QueryRow(t.Context(), `SELECT head_sha FROM decisions`).Scan(&head); err != nil || head != pushed {
		t.Errorf("the hold is for %q, %v", head, err)
	}
}
