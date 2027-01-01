// Package reviewjobs has the questions of pending reviews answered by agents
// that a job service runs, and records the verdict that follows from the
// answers. It keeps no state of its own: what to do next follows from the
// pending reviews and the jobs the service knows, so a restart changes nothing.
package reviewjobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guard"
	"github.com/sharpintelligence/peephole/internal/jobs"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	// RunnerName is under which name the verdicts stand.
	RunnerName = "agent jobs"

	defaultTick   = 20 * time.Second
	leaseName     = "review-jobs"
	leaseDuration = 5 * time.Minute
	claimLifetime = 5 * time.Minute
	restPerTry    = 15 * time.Minute
	keyPrefix     = "review-"
	digestInKey   = 16
	tries         = 2
	replacements  = 5

	recorded = "recorded"
	fault    = "fault"
	failed   = "error"
)

var errMoved = errors.New("the review is no longer about what was asked")

// Store is what the package needs from the database.
type Store interface {
	Acquire(ctx context.Context, name, owner string, duration time.Duration) (store.Lease, bool, error)
	BuiltInRunner(ctx context.Context, name string) (int64, error)
	Offers(ctx context.Context, limits store.ClaimLimits) ([]review.Offer, error)
	NextBundle(ctx context.Context, reviewID int64, lifetime time.Duration) (review.Bundle, error)
	Claim(ctx context.Context, runner, reviewID int64, limits store.ClaimLimits) (review.Assignment, error)
	SubmitVerdict(ctx context.Context, secret string, reviewID int64, report review.Report, live store.LiveHead, lifetime time.Duration) (store.Recorded, error)
}

// Jobs is the job service.
type Jobs interface {
	List(ctx context.Context) ([]jobs.Job, error)
	Get(ctx context.Context, id string) (jobs.Job, error)
	Start(ctx context.Context, request jobs.Request) (jobs.Job, error)
	Cancel(ctx context.Context, id string) error
}

// GitHub reads the current state of a pull request.
type GitHub interface {
	PullRequest(ctx context.Context, repository string, number int) (github.PullRequest, error)
}

// Options configure a Desk. Reviews is how many reviews are worked on at once.
type Options struct {
	Store           Store
	Jobs            Jobs
	GitHub          GitHub
	Agent           string
	TimeLimit       time.Duration
	Reviews         int
	MaxAttempts     int
	VerdictLifetime time.Duration
	Owner           string
	Logger          *slog.Logger
	Metrics         *metrics.Registry
	Now             func() time.Time
	Tick            time.Duration
}

// Desk turns pending reviews into jobs and their answers into verdicts.
type Desk struct {
	Options
	results *metrics.Metric
	// silent are ended jobs of earlier attempts that were read and do not object.
	silent map[string]bool
}

// New returns a Desk.
func New(options Options) *Desk {
	if options.Tick == 0 {
		options.Tick = defaultTick
	}
	return &Desk{Options: options, silent: map[string]bool{}, results: options.Metrics.NewCounter("peephole_review_jobs_total", "Reviews by agent jobs by result.", "result")}
}

// Run works until ctx ends.
func (d *Desk) Run(ctx context.Context) {
	for {
		if err := guard.Call(ctx, d.Logger, "review jobs", func() error { return d.Once(ctx) }); err != nil && ctx.Err() == nil {
			d.Logger.WarnContext(ctx, "review jobs not looked after", "error", err)
		}
		timer := time.NewTimer(d.Tick)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// round is what one look at the reviews and the jobs found.
type round struct {
	runner int64
	known  map[string]jobs.Job
	wanted map[string]bool
	full   bool
}

// Once moves every pending review on as far as it goes now. One replica does
// so at a time. A review that came to nothing rests, longer each time.
func (d *Desk) Once(ctx context.Context) error {
	if _, held, err := d.Store.Acquire(ctx, leaseName, d.Owner, leaseDuration); err != nil || !held {
		return err
	}
	runner, err := d.Store.BuiltInRunner(ctx, RunnerName)
	if err != nil {
		return err
	}
	offers, err := d.Store.Offers(ctx, d.limits())
	if err != nil {
		return err
	}
	listed, err := d.Jobs.List(ctx)
	if err != nil {
		d.results.Increment(failed)
		return err
	}
	maps.DeleteFunc(d.silent, func(id string, _ bool) bool {
		return !slices.ContainsFunc(listed, func(job jobs.Job) bool { return job.ID == id })
	})
	current := &round{runner: runner, known: map[string]jobs.Job{}, wanted: map[string]bool{}}
	for _, job := range listed {
		current.known[job.Key] = job
	}
	keep := map[int64]bool{}
	working := 0
	for _, offer := range offers {
		if working == d.Reviews || offer.Attempts > 0 && d.Now().Sub(offer.LastAttempt) < time.Duration(offer.Attempts)*restPerTry {
			keep[offer.ID] = true
			continue
		}
		occupies := true
		err := guard.Call(ctx, d.Logger, fmt.Sprintf("review %d by jobs", offer.ID), func() (err error) {
			occupies, err = d.advance(ctx, current, offer)
			return err
		})
		if err != nil {
			keep[offer.ID] = true
			if !errors.Is(err, review.ErrNoVerdict) {
				d.results.Increment(failed)
			}
			d.Logger.WarnContext(ctx, "review by jobs not moved on", "review", offer.ID, "repository", offer.Subject.Repository, "number", offer.Subject.Number, "error", err)
		}
		if occupies {
			working++
		}
	}
	return d.cancelOthers(ctx, listed, current.wanted, keep)
}

func (d *Desk) limits() store.ClaimLimits {
	return store.ClaimLimits{Lifetime: claimLifetime, MaxAttempts: d.MaxAttempts, PerRunner: d.Reviews, VerdictLifetime: d.VerdictLifetime}
}

// cancelOthers ends the jobs whose answer nobody waits for any more, because
// the pull request moved or closed or its review is done.
func (d *Desk) cancelOthers(ctx context.Context, listed []jobs.Job, wanted map[string]bool, keep map[int64]bool) error {
	var failures []error
	for _, job := range listed {
		rest, ours := strings.CutPrefix(job.Key, keyPrefix)
		number, _, _ := strings.Cut(rest, "-")
		id, err := strconv.ParseInt(number, 10, 64)
		if !ours || err != nil || job.State.Ended() || wanted[job.Key] || keep[id] {
			continue
		}
		failures = append(failures, d.Jobs.Cancel(ctx, job.ID))
	}
	return errors.Join(failures...)
}

// advance reports whether the review takes up one of the places. One that
// cannot be asked about does not, so that it does not stand in the way.
func (d *Desk) advance(ctx context.Context, current *round, offer review.Offer) (occupies bool, err error) {
	bundle, err := d.Store.NextBundle(ctx, offer.ID, d.VerdictLifetime)
	if err != nil {
		return false, err
	}
	briefs := bundle.Briefs()
	for _, brief := range briefs {
		if size := len(brief.Task(nil)); size > jobs.MaxTaskBytes-review.MaxRefusalBytes {
			return false, fmt.Errorf("the question %s has %d bytes, which is too much for one task, so another runner has to review this", brief.Question, size)
		}
	}
	outcomes := map[review.Question]review.Outcome{}
	for _, brief := range briefs {
		outcome, settled, err := d.ask(ctx, current, offer, brief)
		if err != nil {
			return true, err
		}
		if settled {
			outcomes[brief.Question] = outcome
		}
	}
	if len(outcomes) < len(briefs) {
		return true, nil
	}
	report, err := bundle.Conclude(d.Agent+" in agent jobs", outcomes)
	if err != nil {
		d.results.Increment(fault)
		return true, errors.Join(err, d.countAttempt(ctx, current.runner, offer.ID))
	}
	return true, d.record(ctx, current.runner, offer, briefs, report)
}

// ask looks for the answer to one question and has it asked if there is none
// yet. An answer that does not count is asked for once more, with the reason.
// An objection from an earlier attempt still holds, because that attempt may
// have ended before its verdict was recorded.
func (d *Desk) ask(ctx context.Context, current *round, offer review.Offer, brief review.Brief) (outcome review.Outcome, settled bool, err error) {
	attempt := fmt.Sprintf("%s%d-%d-%d-%s-%s-", keyPrefix, offer.ID, current.runner, offer.Attempts, lastAttempt(offer), brief.Digest()[:digestInKey])
	if outcome.Answer, settled, err = d.objection(ctx, current, offer, brief, attempt); err != nil || settled {
		return outcome, settled, err
	}
	var refused *review.RefusedAnswer
	for try := 1; try <= tries; try++ {
		key, job, known := current.find(attempt + strconv.Itoa(try))
		if !known {
			return outcome, false, d.start(ctx, current, offer, brief, key, refused)
		}
		if !job.State.Ended() {
			return outcome, false, nil
		}
		if job, err = d.Jobs.Get(ctx, job.ID); err != nil {
			return outcome, false, err
		}
		answer, problem := brief.Read(job.Result)
		objects := problem == nil && answer.Reply == brief.Question.SpeaksAgainst()
		switch {
		case job.State != jobs.Succeeded && !objects:
			outcome.Fault = fmt.Sprintf("the job %s %s: %s", job.ID, job.State, job.Error)
			return outcome, true, nil
		case problem != nil:
			outcome.Discarded = append(outcome.Discarded, fmt.Sprintf("%s: %s", problem.Problem, job.Result))
			refused = problem
		case refused != nil && refused.Reply != "" && refused.Reply != answer.Reply && !objects:
			outcome.Fault = "an answer that did not count said something else than the one after it"
			return outcome, true, nil
		default:
			outcome.Answer = answer
			return outcome, true, nil
		}
	}
	outcome.Fault = "no answer counted, the last because " + refused.Problem
	return outcome, true, nil
}

// find returns the job for a question. One that was cancelled, as when its
// review was withdrawn for a while, is replaced by another.
func (r *round) find(first string) (key string, job jobs.Job, known bool) {
	for number := range replacements {
		key = first
		if number > 0 {
			key = fmt.Sprintf("%s-%d", first, number)
		}
		r.wanted[key] = true
		if job, known = r.known[key]; !known || job.State != jobs.Cancelled {
			break
		}
	}
	return key, job, known
}

// objection looks for a job that spoke against the update when it was asked the
// same in another attempt, or before it was cancelled.
func (d *Desk) objection(ctx context.Context, current *round, offer review.Offer, brief review.Brief, attempt string) (review.Answer, bool, error) {
	ofReview, question := fmt.Sprintf("%s%d-", keyPrefix, offer.ID), "-"+brief.Digest()[:digestInKey]+"-"
	for key, job := range current.known {
		same := strings.HasPrefix(key, ofReview) && strings.Contains(key, question)
		if !same || d.silent[job.ID] || !job.State.Ended() || strings.HasPrefix(key, attempt) && job.State != jobs.Cancelled {
			continue
		}
		job, err := d.Jobs.Get(ctx, job.ID)
		if err != nil {
			return review.Answer{}, false, err
		}
		if answer, problem := brief.Read(job.Result); problem == nil && answer.Reply == brief.Question.SpeaksAgainst() {
			return answer, true, nil
		}
		d.silent[job.ID] = true
	}
	return review.Answer{}, false, nil
}

// countAttempt leaves a claim that has expired, so that the attempt counts like
// that of a runner that went silent, and people are told after some of them.
func (d *Desk) countAttempt(ctx context.Context, runner, reviewID int64) error {
	limits := d.limits()
	limits.Lifetime = 0
	_, err := d.Store.Claim(ctx, runner, reviewID, limits)
	return err
}

func lastAttempt(offer review.Offer) string {
	if offer.Attempts == 0 {
		return "0"
	}
	return strconv.FormatInt(offer.LastAttempt.Unix(), 10)
}

func (d *Desk) start(ctx context.Context, current *round, offer review.Offer, brief review.Brief, key string, refused *review.RefusedAnswer) error {
	if current.full {
		return nil
	}
	schema, err := brief.Schema()
	if err != nil {
		return err
	}
	job, err := d.Jobs.Start(ctx, jobs.Request{
		Key: key, Title: fmt.Sprintf("Review #%d: %s", offer.Subject.Number, brief.Question), Access: jobs.ModelOnly, Agent: d.Agent,
		Task: brief.Task(refused), TimeLimitSeconds: int(d.TimeLimit.Seconds()), ResultSchema: schema,
	})
	if errors.Is(err, jobs.ErrBusy) {
		current.full = true
		return nil
	}
	if err != nil {
		return err
	}
	d.Logger.InfoContext(ctx, "question handed to a job", "review", offer.ID, "question", brief.Question, "job", job.ID, "asked_again", refused != nil)
	return nil
}

// record claims the review only now, because jobs can wait in their queue for
// longer than a claim lasts.
func (d *Desk) record(ctx context.Context, runner int64, offer review.Offer, briefs []review.Brief, report review.Report) error {
	live, err := d.GitHub.PullRequest(ctx, offer.Subject.Repository, offer.Subject.Number)
	if err != nil {
		return err
	}
	assignment, err := d.Store.Claim(ctx, runner, offer.ID, d.limits())
	if err != nil {
		return err
	}
	same := func(asked, now review.Brief) bool {
		return asked.Question == now.Question && asked.Digest() == now.Digest()
	}
	if !slices.EqualFunc(briefs, assignment.Bundle.Briefs(), same) {
		return errMoved
	}
	head := store.LiveHead{HeadSHA: live.HeadSHA, BaseBranch: live.BaseBranch, Open: live.Open}
	result, err := d.Store.SubmitVerdict(ctx, assignment.VerdictToken, offer.ID, report, head, d.VerdictLifetime)
	if err != nil {
		return err
	}
	d.results.Increment(recorded)
	d.Logger.InfoContext(ctx, "verdict recorded from jobs", "review", offer.ID, "repository", offer.Subject.Repository, "number", offer.Subject.Number, "head", offer.Subject.HeadSHA,
		"recommendation", report.Recommendation, "summary", report.Summary, "parts_left", result.PartsLeft)
	return nil
}
