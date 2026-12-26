package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/pinfix"
)

const (
	proposalOpened    = "opened"
	proposalPushed    = "pushed"
	proposalNotNeeded = "nothing_to_fix"
	proposalRefused   = "refused"
	proposalFailed    = "temporary_failure"
	proposalTooOld    = "too_old"
)

// fixJob is a pull request that may get a fix, and when a poll last found
// that it may.
type fixJob struct {
	pull      pinfix.Pull
	confirmed time.Time
}

func (j fixJob) isFor(pull pinfix.Pull) bool {
	return j.pull.Number == pull.Number && strings.EqualFold(j.pull.Repository, pull.Repository)
}

// leftoverJob is an open fix whose bot pull request the last poll did not
// find open, and when that poll was.
type leftoverJob struct {
	left      pinfix.Leftover
	confirmed time.Time
}

// openFix is the pull request of a fix that is open for a commit.
type openFix struct {
	carried pinfix.Pull
	fix     github.ProposedPull
}

// fixQueue holds at most one waiting job for each pull request, in the order
// the polls found them, and the leftovers of each repository as its last
// poll found them. The polls fill it and one worker empties it. It also keeps
// which fixes the worker left open, for the comments that the polls write.
// It tells report how many jobs and leftovers wait whenever that may change.
type fixQueue struct {
	mutex     sync.Mutex
	waiting   []fixJob
	running   *fixJob
	leftovers []leftoverJob
	proposed  []openFix
	wake      chan struct{}
	report    func(waiting int)
}

func newFixQueue(report func(waiting int)) *fixQueue {
	return &fixQueue{wake: make(chan struct{}, 1), report: report}
}

func (q *fixQueue) count() {
	q.report(len(q.waiting) + len(q.leftovers))
}

// add never blocks. A job that waits keeps its place and gets the newer
// commit and time. The commit that is being worked on is not queued again.
func (q *fixQueue) add(pull pinfix.Pull, confirmed time.Time) {
	q.mutex.Lock()
	defer q.mutex.Unlock()
	job := fixJob{pull: pull, confirmed: confirmed}
	if index := slices.IndexFunc(q.waiting, func(waiting fixJob) bool { return waiting.isFor(pull) }); index >= 0 {
		q.waiting[index] = job
		return
	}
	if q.running != nil && q.running.isFor(pull) && q.running.pull.HeadSHA == pull.HeadSHA {
		return
	}
	q.waiting = append(q.waiting, job)
	q.count()
	q.awaken()
}

func (q *fixQueue) awaken() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// leave replaces the leftovers of a repository that wait. It never blocks.
func (q *fixQueue) leave(repository string, found []pinfix.Leftover, confirmed time.Time) {
	q.mutex.Lock()
	defer q.mutex.Unlock()
	q.leftovers = slices.DeleteFunc(q.leftovers, func(job leftoverJob) bool { return strings.EqualFold(job.left.Repository, repository) })
	for _, left := range found {
		q.leftovers = append(q.leftovers, leftoverJob{left: left, confirmed: confirmed})
	}
	q.count()
	if len(found) > 0 {
		q.awaken()
	}
}

// keep drops the waiting jobs of a repository whose pull requests are not
// among numbers.
func (q *fixQueue) keep(repository string, numbers []int) {
	q.mutex.Lock()
	defer q.mutex.Unlock()
	q.waiting = slices.DeleteFunc(q.waiting, func(job fixJob) bool {
		return strings.EqualFold(job.pull.Repository, repository) && !slices.Contains(numbers, job.pull.Number)
	})
	q.count()
}

func (q *fixQueue) drop(repository string) {
	q.keep(repository, nil)
	q.leave(repository, nil, time.Time{})
	q.confirm(repository, nil)
}

// settle keeps what the worker found for pull, in place of what it found
// before. Only a fix that is open for the commit of pull counts.
func (q *fixQueue) settle(pull pinfix.Pull, outcome pinfix.Outcome) {
	q.mutex.Lock()
	defer q.mutex.Unlock()
	q.proposed = slices.DeleteFunc(q.proposed, func(known openFix) bool {
		return known.carried.Number == pull.Number && strings.EqualFold(known.carried.Repository, pull.Repository)
	})
	if outcome.Current {
		q.proposed = append(q.proposed, openFix{carried: pull, fix: outcome.Pull})
	}
}

// confirm forgets the proposed fixes of a repository that are not in open,
// which has the number of the carried pull request by that of the fix.
func (q *fixQueue) confirm(repository string, open map[int]int) {
	q.mutex.Lock()
	defer q.mutex.Unlock()
	q.proposed = slices.DeleteFunc(q.proposed, func(known openFix) bool {
		return strings.EqualFold(known.carried.Repository, repository) && open[known.fix.Number] != known.carried.Number
	})
}

func (q *fixQueue) proposedFor(subject facts.Subject) (github.ProposedPull, bool) {
	q.mutex.Lock()
	defer q.mutex.Unlock()
	for _, known := range q.proposed {
		if known.carried.Number == subject.Number && known.carried.HeadSHA == subject.HeadSHA && strings.EqualFold(known.carried.Repository, subject.Repository) {
			return known.fix, true
		}
	}
	return github.ProposedPull{}, false
}

func (q *fixQueue) nextLeftover() (leftoverJob, bool) {
	q.mutex.Lock()
	defer q.mutex.Unlock()
	if len(q.leftovers) == 0 {
		return leftoverJob{}, false
	}
	job := q.leftovers[0]
	q.leftovers = slices.Delete(q.leftovers, 0, 1)
	q.count()
	return job, true
}

func (q *fixQueue) next() (fixJob, bool) {
	q.mutex.Lock()
	defer q.mutex.Unlock()
	if len(q.waiting) == 0 {
		return fixJob{}, false
	}
	job := q.waiting[0]
	q.waiting = slices.Delete(q.waiting, 0, 1)
	q.count()
	q.running = &job
	return job, true
}

func (q *fixQueue) done() {
	q.mutex.Lock()
	defer q.mutex.Unlock()
	q.running = nil
}

func (c *Controller) fixes(repository string) bool {
	return c.options.Fixes != nil && slices.ContainsFunc(c.options.FixRepositories, func(name string) bool { return strings.EqualFold(name, repository) })
}

// queueFix asks for a fix of a change that only the update bot made, and
// reports whether it did. It waits for nothing.
func (c *Controller) queueFix(made conclusion) bool {
	subject := made.decision.Subject
	if !c.fixes(subject.Repository) || !made.decision.Carriable() {
		return false
	}
	c.fixQueue.add(pinfix.Pull{
		Repository: subject.Repository, Number: subject.Number, URL: made.snapshot.URL, Title: made.snapshot.Title, HeadSHA: subject.HeadSHA,
		HeadBranch: made.snapshot.HeadBranch, BaseSHA: made.snapshot.BaseSHA, BaseBranch: subject.BaseBranch,
	}, c.options.Now())
	return true
}

// proposeQueued works off the queue until ctx ends, one fix at a time,
// because one fix can download several large files. It runs beside the
// polls and shares nothing with them but the queue.
func (c *Controller) proposeQueued(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.fixQueue.wake:
			c.proposeWaiting(ctx)
		}
	}
}

// carries returns the number of the pull request that a listed one carries,
// if that is a fix in the repository itself which peephole looks after.
func (c *Controller) carries(repository string, listed github.PullRequest) (int, bool) {
	carried, isFix := c.options.Fixes.Carried(listed.HeadBranch, listed.Description)
	return carried, isFix && strings.EqualFold(listed.HeadRepository, repository)
}

// confirmFixes forgets each proposed fix that the listing of a poll does not
// have, so that no comment links a fix that a person closed or took over.
func (c *Controller) confirmFixes(repository string, listed []github.PullRequest) {
	if !c.fixes(repository) {
		return
	}
	open := map[int]int{}
	for _, pull := range listed {
		if carried, isFix := c.carries(repository, pull); isFix {
			open[pull.Number] = carried
		}
	}
	c.fixQueue.confirm(repository, open)
}

// queueLeftovers asks for the end of each open fix in the listing of a poll
// that carries a pull request which is not among the bot's open ones. It
// reads nothing and waits for nothing.
func (c *Controller) queueLeftovers(repository string, listed []github.PullRequest, open []int) {
	if !c.fixes(repository) {
		return
	}
	var found []pinfix.Leftover
	for _, pull := range listed {
		if carried, isFix := c.carries(repository, pull); isFix && !slices.Contains(open, carried) {
			found = append(found, pinfix.Leftover{Repository: repository, Branch: pull.HeadBranch, Number: pull.Number, Base: pull.BaseBranch, Carried: carried, Description: pull.Description})
		}
	}
	c.fixQueue.leave(repository, found, c.options.Now())
}

// proposeWaiting writes the fixes that wait before it retires a leftover.
func (c *Controller) proposeWaiting(ctx context.Context) {
	for ctx.Err() == nil {
		if job, waiting := c.fixQueue.next(); waiting {
			c.propose(ctx, job)
			c.fixQueue.done()
			continue
		}
		job, waiting := c.fixQueue.nextLeftover()
		if !waiting {
			return
		}
		c.retire(ctx, job)
	}
}

// retire ends peephole's work on one leftover fix. The listing of a poll is
// no proof that the bot's pull request is gone, because it is read in pages
// while pull requests open and close. So the pull request is read by its
// number, and the fix is touched only if GitHub says that it is closed, with
// the time it was closed, and the update bot's. Anything else, and any
// failure, is logged and stops nothing. A job older than a lease is left out, as for propose.
func (c *Controller) retire(ctx context.Context, job leftoverJob) {
	left := job.left
	described := []any{"repository", left.Repository, "fix", left.Number, "number", left.Carried}
	if age := c.options.Now().Sub(job.confirmed); age > c.leaseDuration() {
		c.options.Logger.InfoContext(ctx, "fix left open, no poll confirmed it lately", append(described, "age", age.String())...)
		return
	}
	budget, cancel := context.WithTimeout(ctx, pullRequestBudget)
	defer cancel()
	err := c.panics.Call(budget, fmt.Sprintf("retire fix %d of %s#%d", left.Number, left.Repository, left.Carried), func() error {
		carried, err := c.options.GitHub.PullRequest(budget, left.Repository, left.Carried)
		if errors.Is(err, github.ErrNotFound) || err == nil && (carried.Open || carried.ClosedAt == nil || carried.Author.ID != c.options.Policy.UpdateBot.ID) {
			c.options.Logger.InfoContext(budget, "fix left open, it carries no closed pull request of the update bot", described...)
			return nil
		}
		if err != nil {
			return err
		}
		left.Head, left.Merged = carried.HeadSHA, carried.MergedAt != nil
		retired, err := c.options.Fixes.Retire(budget, left)
		message, reason := "closed a fix", "the pull request it carries was closed without a merge"
		switch {
		case !retired.Closed:
			message, reason = "marked a fix", "the pull request it carries was merged without it"
		case left.Merged:
			reason = "the pull request it carries was merged, and the base branch has its files"
		}
		if retired.Written {
			c.options.Logger.InfoContext(budget, message, append(described, "reason", reason)...)
		}
		return err
	})
	if err != nil && ctx.Err() == nil {
		c.options.Logger.WarnContext(ctx, "fix left open", append(described, "error", err)...)
	}
}

// propose writes the fix for one job and keeps whether one is open for its
// commit, which the next poll says in its comment. A fix that fails is logged and stops
// nothing else. A job that no poll confirmed for as long as a lease lasts is
// left out: what was found then may no longer hold, and the next poll that
// still wants the fix asks again. The limit is on when a fix starts; one
// that started has its budget on top.
func (c *Controller) propose(ctx context.Context, job fixJob) {
	pull := job.pull
	subject := facts.Subject{Repository: pull.Repository, Number: pull.Number, HeadSHA: pull.HeadSHA}
	described := []any{"repository", pull.Repository, "number", pull.Number, "head", pull.HeadSHA}
	if age := c.options.Now().Sub(job.confirmed); age > c.leaseDuration() {
		c.options.Logger.InfoContext(ctx, "fix left out, no poll confirmed it lately", append(described, "age", age.String())...)
		c.measured.proposals.Increment(proposalTooOld)
		return
	}
	budget, cancel := context.WithTimeout(ctx, pullRequestBudget)
	defer cancel()
	var found pinfix.Outcome
	var result string
	err := c.guarded(budget, "propose a fix for", subject, func() error {
		outcome, err := c.options.Fixes.Propose(budget, pull)
		if err == nil {
			found, result = outcome, proposalResult(outcome)
		}
		if outcome.Pushed != "" || outcome.Opened {
			c.options.Logger.InfoContext(budget, "proposed a fix", append(described, "fix", outcome.Pull.URL, "commit", outcome.Pushed, "opened", outcome.Opened)...)
		}
		if outcome.Closed {
			c.options.Logger.InfoContext(budget, "closed a fix", append(described, "fix", outcome.Pull.URL, "reason", closedFor(outcome.Planned))...)
		}
		if outcome.Marked {
			c.options.Logger.InfoContext(budget, "marked a fix", append(described, "fix", outcome.Pull.URL, "reason", "no fix could be made for the commit")...)
		}
		return err
	})
	c.fixQueue.settle(pull, found)
	if err != nil && ctx.Err() == nil {
		transient := pinfix.Transient(err)
		if result = proposalRefused; transient {
			result = proposalFailed
		}
		c.options.Logger.WarnContext(ctx, "no fix proposed", append(described, "transient", transient, "error", err)...)
	}
	if result != "" {
		c.measured.proposals.Increment(result)
	}
}

// proposalResult is empty for a job that needed no work: its fix is up to
// date or no longer peephole's, or its commit is left alone for now.
func proposalResult(outcome pinfix.Outcome) string {
	switch {
	case outcome.Opened:
		return proposalOpened
	case outcome.Pushed != "":
		return proposalPushed
	case outcome.Planned != 0:
		return proposalNotNeeded
	}
	return ""
}

func closedFor(planned pinfix.Result) string {
	if planned == pinfix.NotFixable {
		return "the commit changes a file in a way that gets no fix"
	}
	return "nothing to fix at the commit"
}
