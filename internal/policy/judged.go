package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/review"
)

// JudgedRepository is a repository in which a reviewer decides about what code
// does not recognise. DeploysNothing says that no running program comes from
// it, so that there is nothing to roll back.
type JudgedRepository struct {
	Repository     string `yaml:"repository"`
	DeploysNothing bool   `yaml:"deploys_nothing"`
}

// judgeable are the reasons that say that code has no answer, and not that
// something is wrong. unread are those of them that leave releases in the
// change whose age code does not know.
var (
	judgeable = []Code{PackageFile, UnexpectedChange, NoUpdate, WorkflowChange, NotAllowed, UnknownKind, TitleMismatch}
	unread    = []Code{PackageFile, UnexpectedChange, NoUpdate, WorkflowChange}
)

func (p *Policy) judgedProblems(found *problemList) {
	seen := map[string]bool{}
	for _, entry := range p.AgentsJudge {
		name := strings.ToLower(entry.Repository)
		if !github.ValidRepository(entry.Repository) {
			found.add("reviewers_judge_unread_changes: %q is not owner/name", entry.Repository)
		}
		if seen[name] {
			found.add("reviewers_judge_unread_changes: %s is listed twice", name)
		}
		seen[name] = true
	}
}

func (p *Policy) judged(repository string) (JudgedRepository, bool) {
	index := slices.IndexFunc(p.AgentsJudge, func(entry JudgedRepository) bool { return strings.EqualFold(entry.Repository, repository) })
	if index < 0 {
		return JudgedRepository{}, false
	}
	return p.AgentsJudge[index], true
}

// ReviewersJudge reports whether a reviewer decides about what code does not
// recognise in this repository.
func (p *Policy) ReviewersJudge(repository string) bool {
	_, listed := p.judged(repository)
	return listed
}

// LeftToReviewer says what code could not judge about a change and a reviewer
// can settle.
func (p *Policy) LeftToReviewer(snapshot facts.Snapshot) []string {
	var found []string
	for _, reason := range p.Evaluate(snapshot, nil, snapshot.CollectedAt).Reasons {
		if reason.Outcome == Hold && slices.Contains(judgeable, reason.Code) {
			found = append(found, reason.Detail)
		}
	}
	return found
}

// leaveToReviewer makes the judgeable reasons wait for a reviewer where the
// policy says so, and adds the soak of what code could not date. A verdict that
// approves the change as a whole settles them. One that was not asked about it
// settles nothing, and then the change goes to a person as before.
func (e examination) leaveToReviewer(decision *Decision, verdict *review.Verdict) {
	if !e.policy.ReviewersJudge(e.snapshot.Subject.Repository) {
		return
	}
	_, refused := refuseVerdict(verdict, e.snapshot.Subject, e.now)
	if !refused && !verdict.JudgedUnread() {
		return
	}
	var kept []Reason
	undated := false
	for _, reason := range decision.Reasons {
		if !slices.Contains(judgeable, reason.Code) {
			kept = append(kept, reason)
			continue
		}
		undated = undated || slices.Contains(unread, reason.Code)
		if refused {
			reason.Outcome = Hold
			kept = append(kept, reason)
			continue
		}
		decision.Notes = append(decision.Notes, "the reviewer judged what code could not: "+reason.Detail)
	}
	if until := e.proposedAt().Add(e.longestSoak()); undated && e.now.Before(until) {
		kept = append(kept, Reason{Code: Soaking, Outcome: Hold, Detail: fmt.Sprintf("what code could not read until %s, counted from the last push, because a release is at least as old as its proposal", timestamp(until))})
	}
	decision.Reasons = kept
}

// proposedAt is when the branch got its present content.
func (e examination) proposedAt() time.Time {
	if len(e.snapshot.Pushes) == 0 {
		return e.now
	}
	return slices.MaxFunc(e.snapshot.Pushes, func(first, second facts.Push) int { return first.At.Compare(second.At) }).At
}

// deploysNothing says that nothing has to be rolled back in a repository
// that deploys nothing, whatever the change is.
func (p *Policy) deploysNothing(snapshot *facts.Snapshot) bool {
	entry, listed := p.judged(snapshot.Subject.Repository)
	return listed && entry.DeploysNothing
}
