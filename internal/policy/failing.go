package policy

import (
	"fmt"
	"slices"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// FailuresPass is how long peephole takes it that a failure ends by itself.
const FailuresPass = 24 * time.Hour

const (
	maxFailuresShown = 5
	failingSince     = "not once since %s UTC could peephole gather all facts of this commit. What fails: %s"
	failingLayout    = "2006-01-02 15:04"
)

// FailedSteps returns the failures that hold a change: those met while its
// facts were gathered, lists of tags that could not be read, and scans whose
// data nobody has renewed in time. A list counts only if the change needs one.
func (p *Policy) FailedSteps(snapshot facts.Snapshot, now time.Time) []facts.FailedStep {
	failed := slices.Clone(snapshot.FailedSteps)
	input := examination{policy: p, snapshot: snapshot, now: now}
	for _, update := range snapshot.Updates {
		if update.Release.ListFailure != "" && input.lacksTags(update) {
			failed = append(failed, facts.FailedStep{Step: "list of tags for " + describe(update), Cause: update.Release.ListFailure})
		}
		if _, problem := input.scanOf(update); problem == outdatedData {
			failed = append(failed, facts.FailedStep{Step: "vulnerability data for " + describe(update), Cause: problem})
		}
	}
	return failed
}

// Unexamined is the decision for a change whose examination did not get as
// far as one. It has no reason yet.
func (p *Policy) Unexamined(subject facts.Subject, now time.Time) Decision {
	return Decision{Subject: subject, Outcome: Hold, CodeOutcome: Hold, PolicyVersion: p.digest, DecidedAt: now}
}

// WithLastingFailure returns the decision for a change whose facts could not
// all be gathered for longer than FailuresPass. It needs a person then, and is
// the same decision before.
func (d Decision) WithLastingFailure(failing facts.Failing) Decision {
	if len(failing.Steps) == 0 || d.DecidedAt.Sub(failing.Since) <= FailuresPass {
		return d
	}
	since := failing.Since.UTC().Format(failingLayout)
	reasons := slices.Clone(d.Reasons)
	for index, failed := range failing.Steps {
		text := failed.Step + ": " + failed.Cause
		isCut := index == maxFailuresShown
		if isCut {
			text = fmt.Sprintf("%d more steps", len(failing.Steps)-index)
		}
		reasons = append(reasons, Reason{Code: KeepsFailing, Outcome: NeedsPerson, Detail: fmt.Sprintf(failingSince, since, text)})
		if isCut {
			break
		}
	}
	d.Reasons, d.Outcome, d.ExpiresAt, d.SearchedBase = reasons, NeedsPerson, nil, ""
	return d
}
