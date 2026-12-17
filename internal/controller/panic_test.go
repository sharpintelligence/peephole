package controller_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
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

const brokenPull = 7

// brittle breaks on one pull request, as code does that meets a file nobody thought of.
type brittle struct {
	scan
	*offers
	enriching, offering bool
}

func (b brittle) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	if b.enriching && snapshot.Subject.Number == brokenPull {
		panic("secret text of a file")
	}
	return b.scan.Enrich(ctx, snapshot)
}

func (b brittle) Offer(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot) (policy.Decision, error) {
	if b.offering && snapshot.Subject.Number == brokenPull && decision.Outcome == policy.Merge {
		panic("secret text of a file")
	}
	b.outcomes = append(b.outcomes, decision.Outcome)
	return b.offers.Offer(ctx, lease, decision, snapshot)
}

func TestAPanicHoldsOnlyItsPullRequest(t *testing.T) {
	t.Parallel()

	for name, part := range map[string]brittle{"while it is examined": {enriching: true}, "while its material is prepared": {offering: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			f.twoPulls()
			f.options.Verdicts = verdicts{recommendation: review.Approve}
			f.soaked(t)
			if err := controller.New(f.options).Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if before := f.latestOf(t, brokenPull); before.outcome != policy.Merge {
				t.Fatalf("before: %+v", before)
			}
			log := &bytes.Buffer{}
			part.offers = &offers{}
			f.options.Logger, f.options.Enrichers, f.options.Reviews = slog.New(slog.NewJSONHandler(log, nil)), []controller.Enricher{part}, part
			watcher := controller.New(f.options)
			recorded := len(f.decisions(t))
			for range 2 {
				if err := watcher.Poll(t.Context()); !errors.Is(err, guard.ErrPanic) {
					t.Fatalf("error = %v", err)
				}
			}
			if offered := part.outcomes; len(offered) == 0 || !slices.Contains(offered, policy.Hold) {
				t.Errorf("the review was not withdrawn: %v", offered)
			}
			held, other := f.latestOf(t, brokenPull), f.latestOf(t, 9)
			if held.outcome != policy.Hold || held.codeOutcome != policy.Hold || held.codes != "internal-error" || other.outcome != policy.Merge {
				t.Errorf("broken %+v, other %+v", held, other)
			}
			if added := len(f.decisions(t)) - recorded; added != 3 {
				t.Errorf("%d decisions were added, want one hold and two approvals of the other", added)
			}
			if text := log.String(); !strings.Contains(text, "panic_test.go") || !strings.Contains(text, `"msg":"panic"`) {
				t.Errorf("log = %s", text)
			}
			comment := f.gitHub.comments[101]
			if !strings.Contains(comment, "internal-error") || strings.Contains(comment, "secret text") || f.gitHub.created != 2 {
				t.Errorf("%d comments, the first: %s", f.gitHub.created, comment)
			}
			part.enriching, part.offering = false, false
			f.options.Enrichers, f.options.Reviews = []controller.Enricher{part}, part
			for _, want := range []policy.Outcome{policy.Hold, policy.Merge} {
				if err := controller.New(f.options).Poll(t.Context()); err != nil || f.latestOf(t, brokenPull).outcome != want {
					t.Errorf("after the repair: %v, %+v, want %s", err, f.latestOf(t, brokenPull), want)
				}
			}
		})
	}
}

func (f *fixture) latestOf(t *testing.T, number int) logged {
	t.Helper()
	var last logged
	for _, entry := range f.decisions(t) {
		if entry.number == number {
			last = entry
		}
	}
	return last
}

// listing breaks before any pull request is known.
type listing struct{ *fakeGitHub }

func (l listing) OpenPullRequests(ctx context.Context, name string) ([]github.PullRequest, error) {
	if name == "acme/broken" {
		panic("broken")
	}
	return l.fakeGitHub.OpenPullRequests(ctx, name)
}

func TestAPanicInOneRepositoryLeavesTheOthers(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.options.GitHub, f.options.Repositories = listing{f.gitHub}, []string{"acme/broken", repository}
	if err := controller.New(f.options).Poll(t.Context()); !errors.Is(err, guard.ErrPanic) || len(f.decisions(t)) != 1 {
		t.Errorf("error = %v, %d decisions", err, len(f.decisions(t)))
	}
}

// unreadable breaks before anything but the list of pull requests is known.
type unreadable struct{ *fakeGitHub }

func (unreadable) PullRequest(context.Context, string, int) (github.PullRequest, error) {
	panic("broken")
}

func TestAPanicWithoutAnyFactsHolds(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.options.GitHub = unreadable{f.gitHub}
	if err := controller.New(f.options).Poll(t.Context()); !errors.Is(err, guard.ErrPanic) || outcomesOf(f.decisions(t)) != "hold internal-error" {
		t.Errorf("error = %v, %d decisions", err, len(f.decisions(t)))
	}
}
