package pinfix

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guard"
)

// RetryAfter is how long a pull request's commit is left alone after no fix
// could be worked out for it, so that its downloads are not fetched every
// poll. A failure that is Transient is tried again sooner: see RetryTransient.
const RetryAfter = 6 * time.Hour

// Branches writes peephole's own branches and opens pull requests from them.
type Branches interface {
	Head(ctx context.Context, repository, branch string) (github.BranchHead, bool, error)
	Pulls(ctx context.Context, repository, branch string) ([]github.ProposedPull, error)
	Push(ctx context.Context, repository, branch, parent string, files []github.NewFile, message string, replace bool) (string, error)
	Open(ctx context.Context, repository, branch, base, title, body string) (github.ProposedPull, error)
	Describe(ctx context.Context, repository, branch string, number int, mark, title, body string) (bool, error)
	Retire(ctx context.Context, repository, branch string, number int, mark, reason string, closed bool) (bool, error)
}

// Reader reads a pull request and the newest commit of a branch as they are now.
type Reader interface {
	PullRequest(ctx context.Context, repository string, number int) (github.PullRequest, error)
	BranchHead(ctx context.Context, repository, branch string) (string, error)
}

// Outcome says what Propose did. Pull is the fix's pull request, if there is
// one. It is Current if it is open, looked after by peephole, and carries the
// commit that Propose was asked about. Planned is what a plan found out, and
// zero if none was made or it failed. Marked comes with the error that refused
// the commit.
type Outcome struct {
	Pull    github.ProposedPull
	Planned Result
	Pushed  string
	Opened  bool
	Closed  bool
	Marked  bool
	Current bool
}

func (o Outcome) wrote() bool {
	return o.Pushed != "" || o.Opened || o.Closed
}

// Proposer opens a pull request with the fix for an update, on a branch of
// its own that carries the bot's commits unchanged. It never writes to the
// bot's branch. It closes or marks a fix that the bot's pull request left
// behind, once, and leaves a fix alone that is closed or that it marked.
// Reader tells it, before it closes or marks a fix because of a commit,
// whether the bot's pull request is still at that commit.
type Proposer struct {
	Planner  Planner
	Branches Branches
	Reader   Reader
	Now      func() time.Time

	mutex sync.Mutex
	tried map[string]attempt
}

// attempt is the last failure for one commit of a pull request, how long that
// commit is left alone after it, and how many transient failures led to it.
// It is undescribed if writing an open fix failed, so that its branch may be
// at the commit while its description is not.
type attempt struct {
	at          time.Time
	wait        time.Duration
	failures    int
	undescribed bool
}

// Propose works out and opens the fix for pull, or brings an open fix up to
// the pull request's commit, with its title and description. If writing the
// description failed after the branch was moved, or it tells of another commit,
// both the commit and the description are written again, from one plan. An open
// fix is closed, with the reason in its description, when it finds nothing to
// fix at that commit and the pull request is still open at it. If a fix for
// that commit is refused, an open fix that is not at it is marked. It does nothing
// for a pull request that needs no fix, or that comes from one of peephole's
// own branches, or whose fix is closed or carries StaleMark.
func (p *Proposer) Propose(ctx context.Context, pull Pull) (Outcome, error) {
	if strings.HasPrefix(pull.HeadBranch, p.Planner.Prefix) {
		return Outcome{}, nil
	}
	key := fmt.Sprintf("%s#%d@%s", pull.Repository, pull.Number, pull.HeadSHA)
	if p.recentlyTried(key) {
		return Outcome{}, nil
	}
	branch := Branch(p.Planner.Prefix, pull.Number)
	pulls, err := p.Branches.Pulls(ctx, pull.Repository, branch)
	if err != nil {
		return Outcome{}, err
	}
	outcome, settled := current(pulls)
	if settled || retired(outcome.Pull.Description) {
		return outcome, nil
	}
	head, exists, err := p.Branches.Head(ctx, pull.Repository, branch)
	if err != nil {
		return Outcome{}, err
	}
	upToDate := exists && len(head.Parents) == 1 && head.Parents[0] == pull.HeadSHA
	if upToDate && outcome.Pull.Open && !describesAnother(outcome.Pull.Description, pull) && !p.undescribed(key) {
		outcome.Current = true
		return outcome, nil
	}
	return p.writeOnce(ctx, key, func() (Outcome, error) { return p.write(ctx, pull, outcome, exists, upToDate) })
}

// writeOnce runs write and remembers under key how it ended. A panic counts
// as a failure that is not Transient, and goes on to the caller.
func (p *Proposer) writeOnce(ctx context.Context, key string, write func() (Outcome, error)) (outcome Outcome, err error) {
	err = guard.ErrPanic
	defer func() {
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
		case err != nil || !outcome.wrote():
			p.remember(key, err, outcome.Pull.Open && !outcome.Marked)
		default:
			p.forget(key)
		}
	}()
	return write()
}

// write plans the fix and writes its commit and its pull request. It writes a
// commit also where the branch has one, because that one can come from a plan
// with other files or checksums than the description would list. Its downloads
// are large, so a commit for which it fails is not tried again at once: after
// RetryTransient and then at doubling intervals if the failure is Transient,
// and after RetryAfter for anything else.
func (p *Proposer) write(ctx context.Context, pull Pull, outcome Outcome, exists, upToDate bool) (Outcome, error) {
	proposal, planned, err := p.Planner.Plan(ctx, pull)
	switch {
	case err != nil && outcome.Pull.Open && !upToDate && refusesCommit(err):
		return p.markRefused(ctx, pull, outcome, err)
	case err != nil:
		return Outcome{}, err
	case planned != Fixable && outcome.Pull.Open && !upToDate:
		return p.closeOutdated(ctx, pull, outcome, planned)
	case planned != Fixable:
		return Outcome{Planned: planned}, nil
	}
	outcome.Planned = planned
	if outcome.Pushed, err = p.Branches.Push(ctx, pull.Repository, proposal.Branch, pull.HeadSHA, proposal.Files(), proposal.Message(), exists); err != nil {
		return outcome, err
	}
	if outcome.Pull.Open {
		return p.describe(ctx, outcome, proposal)
	}
	return p.open(ctx, outcome, proposal)
}

// describe gives an open fix the title and description of proposal. A fix
// that was closed or marked in the meantime stays as it is.
func (p *Proposer) describe(ctx context.Context, outcome Outcome, proposal Proposal) (Outcome, error) {
	title, body := proposal.Title(), proposal.Body()
	if outcome.Pull.Title != title || outcome.Pull.Description != body {
		described, err := p.Branches.Describe(ctx, proposal.Pull.Repository, proposal.Branch, outcome.Pull.Number, StaleMark, title, body)
		if err != nil || !described {
			return outcome, err
		}
		outcome.Pull.Title, outcome.Pull.Description = title, body
	}
	outcome.Current = true
	return outcome, nil
}

func (p *Proposer) open(ctx context.Context, outcome Outcome, proposal Proposal) (Outcome, error) {
	opened, err := p.Branches.Open(ctx, proposal.Pull.Repository, proposal.Branch, proposal.Pull.BaseBranch, proposal.Title(), proposal.Body())
	if err != nil {
		return outcome, err
	}
	outcome.Pull, outcome.Opened, outcome.Current = opened, true, true
	return outcome, nil
}

func current(pulls []github.ProposedPull) (Outcome, bool) {
	var outcome Outcome
	for _, pull := range pulls {
		if pull.Open {
			return Outcome{Pull: pull}, false
		}
		outcome.Pull = pull
	}
	return outcome, len(pulls) > 0
}

func (p *Proposer) recentlyTried(key string) bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	last, tried := p.tried[key]
	return tried && p.Now().Sub(last.at) < last.wait
}

func (p *Proposer) undescribed(key string) bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return p.tried[key].undescribed
}

// remember keeps an attempt for RetryAfter longer than its wait, so that the
// next failure of the same commit finds how many came before it. A commit
// stays undescribed until an attempt for it succeeds.
func (p *Proposer) remember(key string, err error, undescribed bool) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	now := p.Now()
	if p.tried == nil {
		p.tried = map[string]attempt{}
	}
	for known, last := range p.tried {
		if now.Sub(last.at) >= last.wait+RetryAfter {
			delete(p.tried, known)
		}
	}
	last := p.tried[key]
	following := last.next(now, err)
	following.undescribed = last.undescribed || undescribed
	p.tried[key] = following
}

func (p *Proposer) forget(key string) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	delete(p.tried, key)
}

func (a attempt) next(now time.Time, err error) attempt {
	var limited *github.RateLimitError
	switch {
	case !Transient(err):
		return attempt{at: now, wait: RetryAfter}
	case errors.As(err, &limited):
		return attempt{at: now, wait: min(max(limited.Until.Sub(now), RetryTransient), RetryAfter), failures: a.failures}
	}
	following := attempt{at: now, wait: min(RetryTransient<<a.failures, RetryAfter), failures: a.failures}
	if following.wait < RetryAfter {
		following.failures++
	}
	return following
}
