package pinfix

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/sharpintelligence/peephole/internal/guardedhttp"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

// StaleMark is the first line of the description of a fix that peephole
// closed or marked. A fix that carries it is a person's from then on.
const StaleMark = "**peephole no longer updates this pull request.**"

const (
	movedReason = "#%d is now at commit %s, %s, so peephole closed this pull request. This one still carries an older commit of #%d. If #%d still needs checksums, a person writes them, in this pull request reopened or in one of their own."
	noneLeft    = "which leaves no checksum behind in the Dockerfiles and YAML files that it changes"
	notFixable  = "which changes a Dockerfile or a YAML file in a way that gets no fix and may leave a checksum behind"

	refusedReason  = "#%d is now at commit %s, for which peephole could not make a fix: %s. This pull request was not rebuilt, so it is for an earlier commit of #%d. A person decides: write the checksums for the new commit here or in a pull request of your own, or close this one."
	refusedAddress = "a file of the release is at an address that peephole does not fetch from"
	refusalLimit   = 500

	closedReason = "#%d was closed without being merged, so peephole closed this pull request too: it closes a fix when the pull request it carries is closed first. If the fix is still wanted, a person can reopen it and merge it by hand."
	mergedReason = "#%d was merged without this pull request. What is left here is the checksums alone. A person merges it if the base branch still has the old checksums, and closes it otherwise."
	hadReason    = "#%[1]d was merged without this pull request, and the base branch already has the checksums: every file that this pull request changes on top of #%[1]d is the same there. Nothing is left to merge, so peephole closed it."
)

// Leftover is an open fix whose bot pull request, Carried, is no longer
// open. Number is the fix's own pull request, Base the branch it goes into and
// Description what it says. Head is the last commit of the bot's pull request.
type Leftover struct {
	Repository  string
	Branch      string
	Number      int
	Base        string
	Carried     int
	Head        string
	Description string
	Merged      bool
}

func retired(description string) bool {
	return strings.HasPrefix(description, StaleMark)
}

// Carried returns the number of the pull request that the fix on branch
// carries. It reports false for a branch that is not exactly the one of a
// fix, and for a fix whose description says that peephole is done with it.
func (p *Proposer) Carried(branch, description string) (int, bool) {
	digits, found := strings.CutPrefix(branch, p.Planner.Prefix+branchTopic)
	number, err := strconv.Atoi(digits)
	if !found || err != nil || number <= 0 || Branch(p.Planner.Prefix, number) != branch || retired(description) {
		return 0, false
	}
	return number, true
}

// Retired says what Retire did: nothing, or a notice was written and the fix
// was perhaps closed.
type Retired struct {
	Written bool
	Closed  bool
}

// Retire ends peephole's work on a fix whose bot pull request is no longer
// open, and says why at the top of its description. It closes the fix,
// unless the bot's pull request was merged and the base branch does not have
// the files of the fix: the fix may then be the only thing that repairs it, so
// it stays open for a person. It writes once for a fix.
func (p *Proposer) Retire(ctx context.Context, left Leftover) (Retired, error) {
	if carried, found := p.Carried(left.Branch, left.Description); !found || carried != left.Carried {
		return Retired{}, nil
	}
	reason, closed := closedReason, true
	if left.Merged {
		has, err := p.baseHasFix(ctx, left)
		if Transient(err) || ctx.Err() != nil {
			return Retired{}, err
		}
		if reason, closed = mergedReason, false; err == nil && has {
			reason, closed = hadReason, true
		}
	}
	written, err := p.Branches.Retire(ctx, left.Repository, left.Branch, left.Number, StaleMark, fmt.Sprintf(reason, left.Carried), closed)
	if err != nil || !written {
		return Retired{}, err
	}
	return Retired{Written: true, Closed: closed}, nil
}

// baseHasFix reports whether the base branch has every file that the fix
// changes on top of the bot's pull request, byte for byte. A fix that does
// anything but modify files, or that changes none, is not compared.
func (p *Proposer) baseHasFix(ctx context.Context, left Leftover) (bool, error) {
	head, exists, err := p.Branches.Head(ctx, left.Repository, left.Branch)
	if err != nil || !exists {
		return false, err
	}
	fix, err := p.Planner.Files.Compare(ctx, left.Repository, left.Head, head.SHA)
	if err != nil || len(fix.Files) == 0 {
		return false, err
	}
	base, err := p.Reader.BranchHead(ctx, left.Repository, left.Base)
	if err != nil {
		return false, err
	}
	entries, err := p.Planner.Files.Tree(ctx, left.Repository, base)
	if err != nil {
		return false, err
	}
	for _, file := range fix.Files {
		entry, found := entryAt(entries, file.Path)
		if file.Status != modifiedStatus || file.SHA == "" || !found || !entry.Regular() || entry.SHA != file.SHA {
			return false, nil
		}
	}
	return true, nil
}

// stillAt reads the pull request once more and reports whether it is open at
// the commit that a poll saw. What peephole writes into an old fix is final,
// so nothing is written if the pull request has moved on or is no longer open:
// the job for its newer commit or the leftovers of the next poll decide.
func (p *Proposer) stillAt(ctx context.Context, pull Pull) (bool, error) {
	current, err := p.Reader.PullRequest(ctx, pull.Repository, pull.Number)
	return err == nil && current.Open && current.HeadSHA == pull.HeadSHA, err
}

// closeOutdated closes the fix of a pull request whose commit gets none, for
// the reason that planned gives.
func (p *Proposer) closeOutdated(ctx context.Context, pull Pull, outcome Outcome, planned Result) (Outcome, error) {
	if still, err := p.stillAt(ctx, pull); err != nil || !still {
		return Outcome{Planned: planned}, err
	}
	found := noneLeft
	if planned == NotFixable {
		found = notFixable
	}
	reason := fmt.Sprintf(movedReason, pull.Number, code(pull.HeadSHA), found, pull.Number, pull.Number)
	closed, err := p.Branches.Retire(ctx, pull.Repository, Branch(p.Planner.Prefix, pull.Number), outcome.Pull.Number, StaleMark, reason, true)
	if err != nil || !closed {
		return Outcome{Planned: planned}, err
	}
	outcome.Pull.Open, outcome.Closed, outcome.Planned = false, true, planned
	return outcome, nil
}

// markRefused marks the fix of a pull request for whose commit a fix was
// refused, and leaves it open. It returns the refusal, or the failure to read
// or write if there was one, so that a passing one is tried again soon.
func (p *Proposer) markRefused(ctx context.Context, pull Pull, outcome Outcome, refusal error) (Outcome, error) {
	still, err := p.stillAt(ctx, pull)
	if err == nil && still {
		cause := safetext.Code(refusal.Error(), refusalLimit)
		if errors.Is(refusal, guardedhttp.ErrRefused) {
			cause = refusedAddress
		}
		reason := fmt.Sprintf(refusedReason, pull.Number, code(pull.HeadSHA), cause, pull.Number)
		outcome.Marked, err = p.Branches.Retire(ctx, pull.Repository, Branch(p.Planner.Prefix, pull.Number), outcome.Pull.Number, StaleMark, reason, false)
	}
	if err != nil {
		return Outcome{}, fmt.Errorf("mark the fix for an earlier commit, after %q: %w", refusal.Error(), err)
	}
	if !outcome.Marked {
		return Outcome{}, refusal
	}
	return outcome, refusal
}
