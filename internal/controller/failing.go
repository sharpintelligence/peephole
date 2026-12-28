package controller

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/safetext"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	examinationStep = "the examination"
	reviewStep      = "preparing the review"

	maxCause     = 200
	causeStart   = 70
	causeReadTo  = 10_000
	leftOut      = " … "
	withoutQuery = "?…"
)

// queries can hold signatures of downloads.
var queries = regexp.MustCompile(`\?[^\s"']+`)

// describeCause words the text of an error for the decision and its comment. A
// long one loses its middle, because it starts with what was tried and ends
// with why that failed.
func describeCause(cause string) string {
	text := []rune(safetext.Line(queries.ReplaceAllString(cause, withoutQuery), causeReadTo))
	if len(text) <= maxCause {
		return string(text)
	}
	end := maxCause - causeStart - len([]rune(leftOut))
	return strings.TrimSpace(string(text[:causeStart])) + leftOut + strings.TrimSpace(string(text[len(text)-end:]))
}

// addFailures notes what failed and sends a change to a person if something
// has failed at every examination for too long. Every cause passes here before
// it is stored or shown.
func (c *Controller) addFailures(ctx context.Context, lease store.Lease, decision policy.Decision, failed []facts.FailedStep) (policy.Decision, error) {
	described := make([]facts.FailedStep, len(failed))
	for index, step := range failed {
		described[index] = facts.FailedStep{Step: step.Step, Cause: describeCause(step.Cause)}
	}
	failing, err := c.options.Store.NoteFailures(ctx, lease, decision.Subject, described, decision.DecidedAt)
	if err != nil {
		return decision, err
	}
	return decision.WithLastingFailure(failing), nil
}

// noteUnexamined notes that an examination ended without a decision. Once that
// has lasted too long, a decision is recorded all the same, with nothing but
// the description of the pull request.
func (c *Controller) noteUnexamined(ctx context.Context, lease store.Lease, known facts.Snapshot, cause error) error {
	ctx, cancel := context.WithTimeout(ctx, pullRequestBudget)
	defer cancel()
	known.CollectedAt = c.options.Now()
	unexamined := c.options.Policy.Unexamined(known.Subject, known.CollectedAt)
	decision, err := c.addFailures(ctx, lease, unexamined, []facts.FailedStep{{Step: examinationStep, Cause: cause.Error()}})
	if err != nil || len(decision.Reasons) == 0 {
		return err
	}
	return c.recordWithoutFacts(ctx, lease, decision, known)
}

// endsWithoutDecision reports whether an examination failed on this pull
// request alone and left it without a decision. A panic has a hold of its own.
func endsWithoutDecision(ctx context.Context, made conclusion, err error) bool {
	return err != nil && made.number == 0 && !mustStop(ctx, err) && !errors.Is(err, store.ErrLeaseLost) && !isPanic(err)
}
