package pinfix

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// StaleMark is the first line of the description of a fix that peephole
// closed or marked. A fix that carries it is a person's from then on.
const StaleMark = "**peephole no longer updates this pull request.**"

const (
	movedReason  = "#%d is now at commit %s, where peephole finds no checksum that it can fix, so it closed this pull request. This one still carries an older commit of #%d. If #%d still needs checksums, a person writes them, in this pull request reopened or in one of their own."
	closedReason = "#%d was closed without being merged, so peephole closed this pull request too: it closes a fix when the pull request it carries is closed first. If the fix is still wanted, a person can reopen it and merge it by hand."
	mergedReason = "#%d was merged without this pull request. What is left here is the checksums alone. A person merges it if the base branch still has the old checksums, and closes it otherwise."
)

// Leftover is an open fix whose bot pull request, Carried, is no longer
// open. Number is the fix's own pull request and Description what it says.
type Leftover struct {
	Repository  string
	Branch      string
	Number      int
	Carried     int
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

// Retire ends peephole's work on a fix whose bot pull request is no longer
// open, and says why at the top of its description. It closes the fix,
// unless the bot's pull request was merged: the fix may then be the only
// thing that repairs the base branch, so it stays open for a person. It
// reports whether it wrote, which it does once for a fix.
func (p *Proposer) Retire(ctx context.Context, left Leftover) (bool, error) {
	if carried, found := p.Carried(left.Branch, left.Description); !found || carried != left.Carried {
		return false, nil
	}
	reason := fmt.Sprintf(closedReason, left.Carried)
	if left.Merged {
		reason = fmt.Sprintf(mergedReason, left.Carried)
	}
	return p.Branches.Retire(ctx, left.Repository, left.Branch, left.Number, StaleMark, reason, !left.Merged)
}

// closeOutdated closes the fix of a pull request at whose commit nothing is
// left to fix. That commit is the one a poll saw. A fix that is closed is
// never opened again, so the pull request is read once more: if it has moved
// on or is no longer open, nothing is written, and the job for its newer
// commit or the leftovers of the next poll decide.
func (p *Proposer) closeOutdated(ctx context.Context, pull Pull, outcome Outcome) (Outcome, error) {
	current, err := p.Reader.PullRequest(ctx, pull.Repository, pull.Number)
	if err != nil || !current.Open || current.HeadSHA != pull.HeadSHA {
		return Outcome{}, err
	}
	reason := fmt.Sprintf(movedReason, pull.Number, code(pull.HeadSHA), pull.Number, pull.Number)
	closed, err := p.Branches.Retire(ctx, pull.Repository, Branch(p.Planner.Prefix, pull.Number), outcome.Pull.Number, StaleMark, reason, true)
	if err != nil || !closed {
		return Outcome{}, err
	}
	outcome.Pull.Open, outcome.Closed = false, true
	return outcome, nil
}
