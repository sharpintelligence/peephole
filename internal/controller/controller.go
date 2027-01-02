// Package controller polls repositories, gathers facts about each of the
// update bot's pull requests, records a decision and reports it. It cannot
// merge; with Merging it asks doorstep to.
package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sharpintelligence/peephole/internal/comment"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guard"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/pinfix"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/repair"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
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
	Comment(ctx context.Context, subject facts.Subject) (store.Comment, error)
	LastFailed(ctx context.Context, subject facts.Subject) (bool, error)
	Unanswered(ctx context.Context, subject facts.Subject, at time.Time) (review.Unanswered, error)
	NoteFailures(ctx context.Context, lease store.Lease, subject facts.Subject, failed []facts.FailedStep, at time.Time) (facts.Failing, error)
	CloseMissing(ctx context.Context, lease store.Lease, repository string, open []int) error
	Record(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot, build string) (int64, bool, error)
}

// Reviews offers changes to reviewers. Offer returns the decision to record,
// which differs when a change cannot be reviewed. It is usable even with an error.
type Reviews interface {
	Offer(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot) (policy.Decision, error)
}

// Fixes opens pull requests that fix an update, beside the update bot's own,
// and ends its work on those whose bot pull request is no longer open.
// Propose and Retire are called beside the polls, for one pull request at a
// time. Carried reads nothing: it tells from a branch and a description
// which pull request an open fix carries, if peephole still looks after it.
type Fixes interface {
	Propose(ctx context.Context, pull pinfix.Pull) (pinfix.Outcome, error)
	Carried(branch, description string) (int, bool)
	Retire(ctx context.Context, left pinfix.Leftover) (pinfix.Retired, error)
}

// Repairs keeps what coding agents are asked to repair and what came of it.
// WantRepair asks for nothing twice.
type Repairs interface {
	WantRepair(ctx context.Context, order repair.Order) (bool, error)
	RepairAgain(ctx context.Context, repository string, pullRequest int, commitSHA string, reasons []string) (bool, error)
	RepairAt(ctx context.Context, repository string, pullRequest int, commitSHA string) (store.ProposedRepair, bool, error)
	LeaveRepair(ctx context.Context, repository string, pullRequest int, commitSHA, reason string) error
}

// Options configure a Controller. Enrichers may be empty and Reviews may be
// nil. Without Modules, changes of Go modules go to a person. A uv.lock file is
// compared wherever a rule of the Policy names pypi, and its packages need
// Releases that know pypi.org. Without Merging
// nothing is ever merged. Without Fixes, or for repositories not in
// FixRepositories, no fix is proposed. Fixes are worked off beside the polls
// by Run, so that neither a decision nor a merge waits for one. Without Inner,
// an action that moves a pin inside goes to a person.
// Without Repairs, or for repositories not in RepairRepositories, no agent is
// asked to repair an update. The pull request of a repair is not
// looked at there either.
// PinRules only word the reason for a version whose checksums stayed, also
// when no fix is proposed.
type Options struct {
	GitHub             GitHub
	Releases           Releases
	Modules            Modules
	Inner              Inner
	Store              Store
	Polls              PollRecorder
	Policy             *policy.Policy
	Verdicts           review.Source
	Reviews            Reviews
	Merging            *Merging
	Fixes              Fixes
	FixRepositories    []string
	Repairs            Repairs
	RepairRepositories []string
	PinRules           map[string][]pinfix.Rule
	Enrichers          []Enricher
	Repositories       []string
	Interval           time.Duration
	MaxAttempts        int
	Comment            bool
	Owner              string
	Build              string
	Logger             *slog.Logger
	Metrics            *metrics.Registry
	Now                func() time.Time
}

// Controller runs the polling loop. It remembers which pull requests are
// broken in case their hold could not be recorded, and which wait for a fix
// to be proposed.
type Controller struct {
	options  Options
	panics   *guard.Journal
	fixQueue *fixQueue
	broken   map[string]bool
	gatherer gatherer
	measured measurements
}

type measurements struct {
	polls     *metrics.Metric
	lastPoll  *metrics.Metric
	outcomes  *metrics.Metric
	recorded  *metrics.Metric
	remaining *metrics.Metric
	silent    *metrics.Metric
	merges    *metrics.Metric
	proposals *metrics.Metric
}

// New returns a Controller.
func New(options Options) *Controller {
	registry := options.Metrics
	waiting := registry.NewGauge("peephole_fixes_waiting", "Fixes that wait to be proposed, closed or marked.")
	report := func(int) {}
	if options.Fixes != nil {
		waiting.Set(0)
		report = func(jobs int) { waiting.Set(float64(jobs)) }
	}
	return &Controller{
		options:  options,
		panics:   guard.NewJournal(options.Logger),
		fixQueue: newFixQueue(report),
		broken:   map[string]bool{},
		gatherer: gatherer{
			gitHub: options.GitHub, releases: options.Releases, modules: options.Modules, policy: options.Policy, ledger: options.Store, inner: options.Inner,
			enrichers: options.Enrichers, pinRules: options.PinRules, logger: options.Logger, now: options.Now, maxAge: upstream.PollAnswerAge, diffs: map[string]reading{}, repairs: options.Repairs,
		},
		measured: measurements{
			polls:     registry.NewCounter("peephole_polls_total", "Polls of a repository by result.", "repository", "result"),
			lastPoll:  registry.NewGauge("peephole_last_successful_poll_timestamp_seconds", "When a repository was last polled without an error.", "repository"),
			outcomes:  registry.NewGauge("peephole_pull_requests", "Open pull requests of the update bot by outcome.", "repository", "outcome"),
			recorded:  registry.NewCounter("peephole_decisions_recorded_total", "Decisions added to the log.", "outcome"),
			remaining: registry.NewGauge("peephole_github_requests_remaining", "Requests left in the GitHub rate limit window."),
			silent:    registry.NewGauge("peephole_reviews_without_verdict", "Updates that wait for a verdict although runners claimed their review again and again.", "repository"),
			merges:    registry.NewCounter("peephole_merge_requests_total", "Answers to merge requests by what is known after them.", "state"),
			proposals: registry.NewCounter("peephole_fix_proposals_total", "Proposals of fixes by result.", "result"),
		},
	}
}

// Run polls until ctx ends, and proposes fixes beside the polls. After
// GitHub's rate limit is reached it waits for the reset.
func (c *Controller) Run(ctx context.Context) {
	var proposing sync.WaitGroup
	proposing.Go(func() { c.proposeQueued(ctx) })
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
			proposing.Wait()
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
		lease := store.Lease{Name: store.RepositoryLease + repository, Owner: c.options.Owner}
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
		err := c.panics.Call(ctx, "poll "+repository, func() (err error) {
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
	return c.options.Store.Acquire(ctx, store.RepositoryLease+repository, c.options.Owner, c.leaseDuration())
}

func (c *Controller) leaseDuration() time.Duration {
	return c.options.Interval + leaseReserve
}

func (c *Controller) pollRepository(ctx context.Context, repository string) (result string, err error) {
	lease, held, err := c.acquire(ctx, repository)
	if err != nil || !held {
		c.forget(repository)
	}
	if err != nil {
		return resultFailed, err
	}
	if !held {
		return resultElsewhere, nil
	}
	defer func() {
		if errors.Is(err, store.ErrLeaseLost) {
			c.forget(repository)
		}
	}()
	pulls, err := c.options.GitHub.OpenPullRequests(ctx, repository)
	if err != nil {
		return resultFailed, err
	}
	var numbers []int
	var ours []github.PullRequest
	for _, pull := range pulls {
		known, err := c.isRepair(ctx, repository, pull)
		if err != nil {
			return resultFailed, err
		}
		if known || c.options.Policy.IsBot(pull.Author.ID) {
			numbers, ours = append(numbers, pull.Number), append(ours, pull)
		}
	}
	if err := c.options.Store.CloseMissing(ctx, lease, repository, numbers); err != nil {
		return resultFailed, err
	}
	c.confirmFixes(repository, pulls)
	requests, err := c.openRequests(ctx, repository)
	if err != nil {
		return resultFailed, err
	}
	settling := c.settleLeft(ctx, requests, ours)
	if mustStop(ctx, settling) {
		return resultFailed, settling
	}
	counts := map[policy.Outcome]int{policy.Merge: 0, policy.Hold: 0, policy.NeedsPerson: 0}
	silent, isCounted := 0, true
	var awaitingFix []int
	var failures []error
	if settling != nil {
		failures = append(failures, settling)
	}
	for _, pull := range ours {
		made, err := c.examine(ctx, lease, repository, pull)
		if made.silent {
			silent++
		}
		isCounted = isCounted && !made.uncounted
		if made.awaitsFix {
			awaitingFix = append(awaitingFix, pull.Number)
		}
		if err == nil {
			counts[made.decision.Outcome]++
			continue
		}
		failures = append(failures, fmt.Errorf("pull request %d: %w", pull.Number, err))
		if mustStop(ctx, err) || errors.Is(err, store.ErrLeaseLost) {
			return resultFailed, errors.Join(failures...)
		}
	}
	c.fixQueue.keep(repository, awaitingFix)
	c.queueLeftovers(repository, pulls, numbers)
	for outcome, count := range counts {
		c.measured.outcomes.Set(float64(count), repository, string(outcome))
	}
	if isCounted {
		c.measured.silent.Set(float64(silent), repository)
	}
	if len(failures) > 0 {
		return resultFailed, errors.Join(failures...)
	}
	return resultOK, nil
}

// forget ends what this replica exports about a repository that it does not
// know to be its own, and the fixes it proposed or meant to propose or retire there. Another one
// may have newer values.
func (c *Controller) forget(repository string) {
	c.fixQueue.drop(repository)
	c.measured.silent.Remove(repository)
	for _, outcome := range []policy.Outcome{policy.Merge, policy.Hold, policy.NeedsPerson} {
		c.measured.outcomes.Remove(repository, string(outcome))
	}
}

// conclusion is a recorded decision and what is left to do about it. It is
// silent if reviewers keep ending without a verdict. If it is uncounted,
// nobody knows, and what was said about that before stays. If it awaits a
// fix, one is queued.
type conclusion struct {
	lease     store.Lease
	notMerged int64
	decision  policy.Decision
	snapshot  facts.Snapshot
	number    int64
	recorded  bool
	silent    bool
	uncounted bool
	awaitsFix bool
	previous  store.Comment
	text      comment.Text
}

// examine decides on one pull request and then publishes the decision. If
// deciding panics, the pull request is held, and an approval from before no
// longer is the latest decision. If publishing fails, the decision stands and
// the next poll publishes again. A fix is only queued, so the merge request
// does not wait for it. An examination that keeps ending without a decision
// is told to a person in the end.
func (c *Controller) examine(ctx context.Context, lease store.Lease, repository string, listed github.PullRequest) (conclusion, error) {
	budget, cancel := context.WithTimeout(ctx, pullRequestBudget)
	defer cancel()
	known := describePull(repository, listed)
	made, err := c.examineOnce(budget, lease, known, upstream.PollAnswerAge)
	if endsWithoutDecision(ctx, made, err) {
		err = errors.Join(err, c.noteUnexamined(ctx, lease, known, err))
	}
	if err != nil {
		return made, err
	}
	awaitsFix := c.queueFix(made)
	if err := c.lookAfterRepair(ctx, made); err != nil {
		return made, err
	}
	if made.decision.Outcome == policy.Merge && c.merges(repository) {
		made, err = c.merge(ctx, lease, made, listed)
	}
	made.awaitsFix = awaitsFix
	return made, err
}

func (c *Controller) examineOnce(ctx context.Context, lease store.Lease, known facts.Snapshot, maxAge time.Duration) (conclusion, error) {
	var made conclusion
	err := c.guarded(ctx, "examine", known.Subject, func() (err error) {
		made, err = c.decide(ctx, &known, maxAge)
		return err
	})
	if isPanic(err) {
		return conclusion{}, errors.Join(err, c.holdBroken(ctx, lease, known))
	}
	if made.number == 0 {
		return conclusion{}, err
	}
	publishing := c.publish(ctx, &made)
	return made, errors.Join(err, publishing)
}

func isPanic(err error) bool {
	return errors.Is(err, guard.ErrPanic)
}

func (c *Controller) guarded(ctx context.Context, step string, subject facts.Subject, work func() error) error {
	return c.panics.Call(ctx, fmt.Sprintf("%s %s at %s", step, pullName(subject), subject.HeadSHA), work)
}

func pullName(subject facts.Subject) string {
	return fmt.Sprintf("%s#%d", subject.Repository, subject.Number)
}

// holdBroken holds a pull request of which only the description is known,
// because anything else can be what the examination failed on.
func (c *Controller) holdBroken(ctx context.Context, lease store.Lease, known facts.Snapshot) error {
	ctx, cancel := context.WithTimeout(ctx, pullRequestBudget)
	defer cancel()
	c.broken[pullName(known.Subject)] = true
	known.CollectedAt = c.options.Now()
	return c.recordWithoutFacts(ctx, lease, c.options.Policy.Broken(known.Subject, known.CollectedAt), known)
}

// recordWithoutFacts records and publishes a refusal of a pull request of
// which only the description is known. It is recorded before anything else is
// tried, and no step depends on another one except that the facts of an open
// review are left alone.
func (c *Controller) recordWithoutFacts(ctx context.Context, lease store.Lease, decision policy.Decision, known facts.Snapshot) error {
	held := conclusion{lease: lease, decision: decision}
	holding := c.guarded(ctx, "hold", known.Subject, func() (err error) {
		held.number, held.recorded, err = c.options.Store.Record(ctx, lease, held.decision, known, c.options.Build)
		return err
	})
	withdrawing := c.guarded(ctx, "withdraw the review of", known.Subject, func() error {
		if c.options.Reviews == nil {
			return nil
		}
		_, err := c.options.Reviews.Offer(ctx, lease, held.decision, known)
		return err
	})
	describing := c.guarded(ctx, "describe", known.Subject, func() (err error) {
		if withdrawing == nil {
			held.previous, err = c.options.Store.SaveSnapshot(ctx, lease, known)
		} else {
			held.previous, err = c.options.Store.Comment(ctx, known.Subject)
		}
		held.text = c.render(held.decision, known)
		return err
	})
	failed := errors.Join(holding, withdrawing, describing)
	if holding != nil || describing != nil {
		return failed
	}
	return errors.Join(failed, c.publish(ctx, &held))
}

// decide does everything a decision depends on before it records the decision.
// Only then does it forget the failures of earlier examinations, because one
// that ends without a decision is a failure too. It keeps the subject it
// worked on for the hold that follows a panic.
func (c *Controller) decide(ctx context.Context, known *facts.Snapshot, maxAge time.Duration) (conclusion, error) {
	repository, number := known.Subject.Repository, known.Subject.Number
	lease, acquired, err := c.acquire(ctx, repository)
	if err != nil {
		return conclusion{}, err
	}
	if !acquired {
		return conclusion{}, store.ErrLeaseLost
	}

	collector := c.gatherer
	collector.maxAge = maxAge
	snapshot, err := collector.gather(ctx, repository, number)
	if err != nil {
		return conclusion{}, err
	}
	c.options.Policy.SettleTags(&snapshot)
	c.options.Policy.SettleRollback(&snapshot)
	known.Subject = snapshot.Subject
	previous, err := c.options.Store.SaveSnapshot(ctx, lease, snapshot)
	if err != nil {
		return conclusion{}, err
	}
	recovering, err := c.options.Store.LastFailed(ctx, snapshot.Subject)
	if err != nil {
		return conclusion{}, err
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
	failed := c.options.Policy.FailedSteps(snapshot, decision.DecidedAt)
	if offering != nil {
		failed = append(failed, facts.FailedStep{Step: reviewStep, Cause: offering.Error()})
	}
	if recovering || c.broken[pullName(snapshot.Subject)] {
		decision = decision.AfterFailure()
	}
	if len(failed) > 0 {
		decision, err = c.addFailures(ctx, lease, decision, failed)
		if err != nil {
			return conclusion{}, errors.Join(offering, err)
		}
	}
	decision, notMerged, err := c.afterRequests(ctx, decision, snapshot, previous.ID)
	if err != nil {
		return conclusion{}, errors.Join(offering, err)
	}
	made := conclusion{lease: lease, notMerged: notMerged, decision: decision, snapshot: snapshot, previous: previous, text: c.render(decision, snapshot)}
	if decision.AwaitsReview() {
		claims, err := c.options.Store.Unanswered(ctx, snapshot.Subject, c.options.Now())
		offering, made.uncounted = errors.Join(offering, err), err != nil
		if claims.WorthTelling(c.options.MaxAttempts) {
			made.silent, made.text = true, made.text.WithUnanswered(claims)
		}
	}
	made.number, made.recorded, err = c.options.Store.Record(ctx, lease, decision, snapshot, c.options.Build)
	if err != nil {
		return conclusion{}, errors.Join(offering, err)
	}
	delete(c.broken, pullName(snapshot.Subject))
	if len(failed) == 0 {
		_, err = c.options.Store.NoteFailures(ctx, lease, snapshot.Subject, nil, decision.DecidedAt)
	}
	return made, errors.Join(offering, err)
}

func (c *Controller) render(decision policy.Decision, snapshot facts.Snapshot) comment.Text {
	text := comment.Render(decision, snapshot)
	if fix, proposed := c.fixQueue.proposedFor(decision.Subject); proposed {
		text = text.WithFix(fix.Number, fix.URL)
	}
	if c.merges(snapshot.Subject.Repository) {
		return text.WithMerging("")
	}
	return text
}

// publish makes a recorded decision known. It cannot change it any more.
func (c *Controller) publish(ctx context.Context, made *conclusion) error {
	subject := made.decision.Subject
	return c.guarded(ctx, "publish the decision on", subject, func() (err error) {
		if made.recorded {
			c.measured.recorded.Increment(string(made.decision.Outcome))
			c.options.Logger.InfoContext(ctx, "decided", "repository", subject.Repository, "number", subject.Number, "head", subject.HeadSHA,
				"outcome", made.decision.Outcome, "code_outcome", made.decision.CodeOutcome, "decision", made.number)
		}
		if !c.options.Comment || made.uncounted {
			return nil
		}
		made.previous, err = c.report(ctx, made.lease, subject, made.previous, made.text.Numbered(made.number))
		return err
	})
}

// report edits only the comment whose identifier peephole stored when it
// created it, and returns what is there now. Comments are never searched, so a
// look-alike cannot be mistaken for it.
func (c *Controller) report(ctx context.Context, lease store.Lease, subject facts.Subject, previous store.Comment, text string) (store.Comment, error) {
	current := store.Comment{ID: previous.ID, Digest: comment.Digest(text)}
	if current == previous {
		return current, nil
	}
	if current.ID != 0 {
		err := c.options.GitHub.UpdateComment(ctx, subject.Repository, current.ID, text)
		if err == nil {
			return current, c.options.Store.SaveComment(ctx, lease, subject, current)
		}
		if !errors.Is(err, github.ErrNotFound) {
			return previous, err
		}
	}
	id, err := c.options.GitHub.CreateComment(ctx, subject.Repository, subject.Number, text)
	if err != nil {
		return previous, err
	}
	current.ID = id
	return current, c.options.Store.SaveComment(ctx, lease, subject, current)
}
