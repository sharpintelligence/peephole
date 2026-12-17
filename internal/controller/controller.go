// Package controller polls repositories, gathers facts about each of the
// update bot's pull requests, records a decision and reports it. It has no
// way to merge.
package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sharpintelligence/peephole/internal/comment"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guard"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	leasePrefix       = "repository:"
	leaseReserve      = 10 * time.Minute
	pullRequestBudget = 5 * time.Minute
	releaseTimeout    = 5 * time.Second
	resultOK          = "ok"
	resultFailed      = "failed"
	resultElsewhere   = "held-elsewhere"
)

// PollRecorder remembers how each poll ended, so that a report can say whether
// peephole has been working.
type PollRecorder interface {
	RecordPoll(ctx context.Context, repository string, at time.Time, outcome string) error
}

// Store is what the controller keeps in the database.
type Store interface {
	Ledger
	Acquire(ctx context.Context, name, owner string, duration time.Duration) (store.Lease, bool, error)
	Release(ctx context.Context, lease store.Lease) error
	SaveSnapshot(ctx context.Context, lease store.Lease, snapshot facts.Snapshot) (store.Comment, error)
	SaveComment(ctx context.Context, lease store.Lease, subject facts.Subject, comment store.Comment) error
	CloseMissing(ctx context.Context, lease store.Lease, repository string, open []int) error
	Record(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot, build string) (int64, bool, error)
}

// Reviews offers changes to reviewers. Offer returns the decision to record,
// which differs when a change cannot be reviewed. It is usable even with an error.
type Reviews interface {
	Offer(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot) (policy.Decision, error)
}

// Options configure a Controller. Enrichers may be empty and Reviews may be
// nil. Without Modules, changes of Go modules go to a person.
type Options struct {
	GitHub       GitHub
	Releases     Releases
	Modules      Modules
	Store        Store
	Polls        PollRecorder
	Policy       *policy.Policy
	Verdicts     review.Source
	Reviews      Reviews
	Enrichers    []Enricher
	Repositories []string
	Interval     time.Duration
	Comment      bool
	Owner        string
	Build        string
	Logger       *slog.Logger
	Metrics      *metrics.Registry
	Now          func() time.Time
}

// Controller runs the polling loop.
type Controller struct {
	options  Options
	gatherer gatherer
	measured measurements
}

type measurements struct {
	polls     *metrics.Metric
	lastPoll  *metrics.Metric
	outcomes  *metrics.Metric
	recorded  *metrics.Metric
	remaining *metrics.Metric
}

// New returns a Controller.
func New(options Options) *Controller {
	registry := options.Metrics
	return &Controller{
		options: options,
		gatherer: gatherer{
			gitHub: options.GitHub, releases: options.Releases, modules: options.Modules, policy: options.Policy, ledger: options.Store,
			enrichers: options.Enrichers, logger: options.Logger, now: options.Now, diffs: map[string]reading{},
		},
		measured: measurements{
			polls:     registry.NewCounter("peephole_polls_total", "Polls of a repository by result.", "repository", "result"),
			lastPoll:  registry.NewGauge("peephole_last_successful_poll_timestamp_seconds", "When a repository was last polled without an error.", "repository"),
			outcomes:  registry.NewGauge("peephole_pull_requests", "Open pull requests of the update bot by outcome.", "repository", "outcome"),
			recorded:  registry.NewCounter("peephole_decisions_recorded_total", "Decisions added to the log.", "outcome"),
			remaining: registry.NewGauge("peephole_github_requests_remaining", "Requests left in the GitHub rate limit window."),
		},
	}
}

// Run polls until ctx ends. After GitHub's rate limit is reached it waits for the reset.
func (c *Controller) Run(ctx context.Context) {
	for {
		pause := c.options.Interval
		var limited *github.RateLimitError
		if err := c.Poll(ctx); errors.As(err, &limited) {
			pause = max(pause, limited.Until.Sub(c.options.Now()))
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			timer.Stop()
			c.releaseAll(ctx)
			return
		case <-timer.C:
		}
	}
}

func (c *Controller) releaseAll(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseTimeout)
	defer cancel()
	for _, repository := range c.options.Repositories {
		lease := store.Lease{Name: leasePrefix + repository, Owner: c.options.Owner}
		if err := c.options.Store.Release(ctx, lease); err != nil {
			c.options.Logger.WarnContext(ctx, "lease not released", "error", err)
		}
	}
}

// Poll examines every repository once. A failing repository does not stop the
// others; reaching the rate limit stops all of them.
func (c *Controller) Poll(ctx context.Context) error {
	var failures []error
	for _, repository := range c.options.Repositories {
		result := resultFailed
		err := guard.Call(ctx, c.options.Logger, "poll "+repository, func() (err error) {
			result, err = c.pollRepository(ctx, repository)
			return err
		})
		c.measured.polls.Increment(repository, result)
		c.recordPoll(ctx, repository, result, err)
		c.measured.remaining.Set(float64(c.options.GitHub.Remaining()))
		if err == nil {
			if result == resultOK {
				c.measured.lastPoll.Set(float64(c.options.Now().Unix()), repository)
			}
			continue
		}
		c.options.Logger.ErrorContext(ctx, "poll failed", "repository", repository, "error", err)
		failures = append(failures, err)
		if mustStop(ctx, err) && !errors.Is(err, github.ErrCredentials) {
			break
		}
	}
	return errors.Join(failures...)
}

func (c *Controller) recordPoll(ctx context.Context, repository, result string, pollErr error) {
	if c.options.Polls == nil || result == resultElsewhere {
		return
	}
	if err := c.options.Polls.RecordPoll(context.WithoutCancel(ctx), repository, c.options.Now(), pollOutcome(pollErr)); err != nil {
		c.options.Logger.WarnContext(ctx, "poll result not recorded", "repository", repository, "error", err)
	}
}

// Outcomes recorded for a poll. A failure is recorded as a fixed category and
// never as the text of the error, which can hold addresses and credentials
// of internal services; the log has the text.
const (
	OutcomeOK          = store.PollOK
	OutcomeRateLimited = "rate limited"
	OutcomeCredentials = "credentials"
	OutcomeGitHubError = "GitHub error"
	OutcomeTimeout     = "timeout"
	OutcomeDatabase    = "database"
	OutcomeLeaseLost   = "lease lost"
	OutcomeOther       = "other"
)

func pollOutcome(err error) string {
	var limited *github.RateLimitError
	var status *github.StatusError
	var database *pgconn.PgError
	var connection *pgconn.ConnectError
	switch {
	case err == nil:
		return OutcomeOK
	case errors.As(err, &limited):
		return OutcomeRateLimited
	case errors.Is(err, github.ErrCredentials):
		return OutcomeCredentials
	case errors.Is(err, context.DeadlineExceeded):
		return OutcomeTimeout
	case errors.As(err, &status), errors.Is(err, github.ErrIncomplete), errors.Is(err, github.ErrNotFound):
		return OutcomeGitHubError
	case errors.As(err, &database), errors.As(err, &connection):
		return OutcomeDatabase
	case errors.Is(err, store.ErrLeaseLost):
		return OutcomeLeaseLost
	default:
		return OutcomeOther
	}
}

func (c *Controller) acquire(ctx context.Context, repository string) (store.Lease, bool, error) {
	return c.options.Store.Acquire(ctx, leasePrefix+repository, c.options.Owner, c.options.Interval+leaseReserve)
}

func (c *Controller) pollRepository(ctx context.Context, repository string) (string, error) {
	lease, held, err := c.acquire(ctx, repository)
	if err != nil {
		return resultFailed, err
	}
	if !held {
		return resultElsewhere, nil
	}
	pulls, err := c.options.GitHub.OpenPullRequests(ctx, repository)
	if err != nil {
		return resultFailed, err
	}
	var numbers []int
	for _, pull := range pulls {
		if pull.Author.ID == c.options.Policy.UpdateBot.ID {
			numbers = append(numbers, pull.Number)
		}
	}
	if err := c.options.Store.CloseMissing(ctx, lease, repository, numbers); err != nil {
		return resultFailed, err
	}
	counts := map[policy.Outcome]int{policy.Merge: 0, policy.Hold: 0, policy.NeedsPerson: 0}
	var failures []error
	for _, number := range numbers {
		outcome, err := c.examine(ctx, repository, number)
		if err == nil {
			counts[outcome]++
			continue
		}
		failures = append(failures, fmt.Errorf("pull request %d: %w", number, err))
		if mustStop(ctx, err) || errors.Is(err, store.ErrLeaseLost) {
			return resultFailed, errors.Join(failures...)
		}
	}
	for outcome, count := range counts {
		c.measured.outcomes.Set(float64(count), repository, string(outcome))
	}
	if len(failures) > 0 {
		return resultFailed, errors.Join(failures...)
	}
	return resultOK, nil
}

// examine decides on one pull request. If that panics, the pull request is
// held, and an approval from before no longer is the latest decision.
func (c *Controller) examine(ctx context.Context, repository string, number int) (outcome policy.Outcome, err error) {
	var lease store.Lease
	task := fmt.Sprintf("examine %s#%d", repository, number)
	err = guard.Call(ctx, c.options.Logger, task, func() (err error) {
		outcome, err = c.decide(ctx, repository, number, &lease)
		return err
	})
	if !errors.Is(err, guard.ErrPanic) {
		return outcome, err
	}
	return "", errors.Join(err, guard.Call(ctx, c.options.Logger, "hold "+task, func() error { return c.holdBroken(ctx, lease, repository, number) }))
}

// holdBroken uses nothing of what was gathered, because any of it can be what
// the examination failed on.
func (c *Controller) holdBroken(ctx context.Context, lease store.Lease, repository string, number int) error {
	ctx, cancel := context.WithTimeout(ctx, pullRequestBudget)
	defer cancel()
	pull, err := c.options.GitHub.PullRequest(ctx, repository, number)
	if err != nil {
		return err
	}
	snapshot := describePull(repository, pull)
	snapshot.CollectedAt = c.options.Now()
	previous, err := c.options.Store.SaveSnapshot(ctx, lease, snapshot)
	if err != nil {
		return err
	}
	decision := c.options.Policy.Broken(snapshot.Subject, c.options.Now())
	if c.options.Reviews != nil {
		_, err = c.options.Reviews.Offer(ctx, lease, decision, snapshot)
	}
	return errors.Join(err, c.conclude(ctx, lease, decision, snapshot, previous))
}

func (c *Controller) decide(ctx context.Context, repository string, number int, held *store.Lease) (policy.Outcome, error) {
	lease, acquired, err := c.acquire(ctx, repository)
	if err != nil {
		return "", err
	}
	if !acquired {
		return "", store.ErrLeaseLost
	}
	*held = lease
	ctx, cancel := context.WithTimeout(ctx, pullRequestBudget)
	defer cancel()

	snapshot, err := c.gatherer.gather(ctx, repository, number)
	if err != nil {
		return "", err
	}
	previous, err := c.options.Store.SaveSnapshot(ctx, lease, snapshot)
	if err != nil {
		return "", err
	}
	verdict, err := c.options.Verdicts.Verdict(ctx, snapshot.Subject)
	if err != nil {
		c.gatherer.markIncomplete(ctx, &snapshot, "reviewer verdict", err)
		verdict = nil
	}
	if snapshot.Rollback != nil {
		snapshot.Rollback.Raise(verdict.RollbackReasons()...)
	}
	decision := c.options.Policy.Evaluate(snapshot, verdict, c.options.Now())
	var offering error
	if c.options.Reviews != nil {
		decision, offering = c.options.Reviews.Offer(ctx, lease, decision, snapshot)
	}
	if err := c.conclude(ctx, lease, decision, snapshot, previous); err != nil {
		return "", errors.Join(offering, err)
	}
	return decision.Outcome, offering
}

// conclude records a decision and reports it.
func (c *Controller) conclude(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot, previous store.Comment) error {
	logNumber, recorded, err := c.options.Store.Record(ctx, lease, decision, snapshot, c.options.Build)
	if err != nil {
		return err
	}
	if recorded {
		c.measured.recorded.Increment(string(decision.Outcome))
		c.options.Logger.InfoContext(ctx, "decided", "repository", snapshot.Subject.Repository, "number", snapshot.Subject.Number, "head", snapshot.Subject.HeadSHA,
			"outcome", decision.Outcome, "code_outcome", decision.CodeOutcome, "decision", logNumber)
	}
	if !c.options.Comment {
		return nil
	}
	return c.report(ctx, lease, snapshot.Subject, previous, comment.Render(decision, snapshot, logNumber))
}

// report edits only the comment whose identifier peephole stored when it
// created it. Comments are never searched, so a look-alike cannot be mistaken for it.
func (c *Controller) report(ctx context.Context, lease store.Lease, subject facts.Subject, previous store.Comment, text string) error {
	current := store.Comment{ID: previous.ID, Digest: comment.Digest(text)}
	if current == previous {
		return nil
	}
	if current.ID != 0 {
		err := c.options.GitHub.UpdateComment(ctx, subject.Repository, current.ID, text)
		if err == nil {
			return c.options.Store.SaveComment(ctx, lease, subject, current)
		}
		if !errors.Is(err, github.ErrNotFound) {
			return err
		}
	}
	id, err := c.options.GitHub.CreateComment(ctx, subject.Repository, subject.Number, text)
	if err != nil {
		return err
	}
	current.ID = id
	return c.options.Store.SaveComment(ctx, lease, subject, current)
}
