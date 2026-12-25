package controller

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/pinfix"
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

// fixQueue holds at most one waiting job for each pull request, in the order
// the polls found them. The polls fill it and one worker empties it.
type fixQueue struct {
	mutex   sync.Mutex
	waiting []fixJob
	running *fixJob
	wake    chan struct{}
}

func newFixQueue() *fixQueue {
	return &fixQueue{wake: make(chan struct{}, 1)}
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
	select {
	case q.wake <- struct{}{}:
	default:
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
}

func (q *fixQueue) drop(repository string) {
	q.keep(repository, nil)
}

func (q *fixQueue) next() (fixJob, bool) {
	q.mutex.Lock()
	defer q.mutex.Unlock()
	if len(q.waiting) == 0 {
		return fixJob{}, false
	}
	job := q.waiting[0]
	q.waiting = slices.Delete(q.waiting, 0, 1)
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

func (c *Controller) proposeWaiting(ctx context.Context) {
	for ctx.Err() == nil {
		job, waiting := c.fixQueue.next()
		if !waiting {
			return
		}
		c.propose(ctx, job)
		c.fixQueue.done()
	}
}

// propose writes the fix for one job. A fix that fails is logged and stops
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
		return
	}
	budget, cancel := context.WithTimeout(ctx, pullRequestBudget)
	defer cancel()
	err := c.guarded(budget, "propose a fix for", subject, func() error {
		outcome, err := c.options.Fixes.Propose(budget, pull)
		if outcome.Pushed != "" || outcome.Opened {
			c.options.Logger.InfoContext(budget, "proposed a fix", append(described, "fix", outcome.Pull.URL, "commit", outcome.Pushed, "opened", outcome.Opened)...)
		}
		return err
	})
	if err != nil && ctx.Err() == nil {
		c.options.Logger.WarnContext(ctx, "no fix proposed", append(described, "transient", pinfix.Transient(err), "error", err)...)
	}
}
