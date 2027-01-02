package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const workflowsPath = ".github/"

// Broken says what a coding agent would have to repair before the change could
// be merged: checks that failed, what a reviewer objects to, and a base branch
// that has overtaken the change, which many bots leave until their next run. The
// last counts only once the soak is over, because nothing merges before, and the
// base branch may move again. It
// is empty while checks still run, for what a person has to decide anyway, for
// the repair of an update that is gone, and for a change of workflows, which
// no agent may write.
func (d Decision) Broken(snapshot facts.Snapshot) []string {
	waits := func(reason Reason) bool {
		return reason.Outcome == NeedsPerson || reason.Code == CheckPending
	}
	workflow := func(file string) bool { return strings.HasPrefix(file, workflowsPath) }
	if snapshot.Repair != nil && !snapshot.Repair.Current || !d.Carriable() || slices.ContainsFunc(d.Reasons, waits) || slices.ContainsFunc(snapshot.Files, workflow) {
		return nil
	}
	soaks := slices.ContainsFunc(d.Reasons, func(reason Reason) bool { return reason.Code == Soaking })
	var found []string
	for _, reason := range d.Reasons {
		if reason.Code == CheckFailed {
			found = append(found, "this check failed: "+reason.Detail)
		}
		if reason.Code == BaseChanged && !soaks {
			found = append(found, "nobody knows whether it still works on the base branch, where the same files changed: "+reason.Detail)
		}
		if reason.Code == VerdictHolds {
			found = append(found, objections(d.Verdict)...)
		}
	}
	return found
}

func objections(verdict *review.Verdict) []string {
	if verdict == nil || verdict.Report == nil {
		return nil
	}
	var found []string
	for question, answer := range verdict.Report.Answers {
		if answer.Reply != question.SpeaksAgainst() {
			continue
		}
		for _, claim := range answer.Claims {
			found = append(found, fmt.Sprintf("a reviewer objects (%s): %s (%s)", question, claim.Text, strings.Join(claim.Sources, ", ")))
		}
	}
	slices.Sort(found)
	return found
}
