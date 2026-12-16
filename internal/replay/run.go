package replay

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"slices"
	"time"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/runner"
)

const (
	onlyReview   = 1
	claimReserve = 2 * time.Minute
)

// ErrCommand means the reviewer could not be started at all.
var ErrCommand = errors.New("the reviewer cannot be started")

// Reviewer runs a command on an assignment and returns the verdict document
// it wrote. runner.Runner is the one production uses.
type Reviewer interface {
	Review(ctx context.Context, assignment review.Assignment) ([]byte, error)
}

// Options configure Run. Without a Reviewer only the code checks are scored.
// Save, if set, receives the result after every review, so that a long
// comparison can be stopped without losing what is done.
type Options struct {
	Reviewer Reviewer
	Label    string
	Runs     int
	Timeout  time.Duration
	Build    string
	Policy   string
	Now      func() time.Time
	Save     func(Result) error
}

// Run scores every rehearsal. It goes through all cases before it repeats
// one. If ctx ends it returns what is done, with Finished unset.
func Run(ctx context.Context, rehearsals []*Rehearsal, options Options) (Result, error) {
	result := Result{
		Version: ResultVersion, Label: options.Label, Build: options.Build, Policy: options.Policy,
		QuestionsVersion: review.QuestionsVersion, StartedAt: options.Now().UTC(), Runs: options.Runs, Cases: []CaseResult{},
	}
	for _, rehearsal := range rehearsals {
		result.Cases = append(result.Cases, describeCase(rehearsal))
	}
	if options.Reviewer == nil {
		result.Runs = 0
	}
	for run := 1; run <= result.Runs; run++ {
		for index, rehearsal := range rehearsals {
			entry, err := rehearsal.review(ctx, options)
			if ctx.Err() != nil {
				result.summarise()
				return result, ctx.Err()
			}
			if err != nil {
				return result, err
			}
			entry.Run = run
			result.Cases[index].add(entry)
			result.summarise()
			if err := options.save(result); err != nil {
				return result, err
			}
		}
	}
	result.Finished = true
	result.summarise()
	return result, options.save(result)
}

func (o Options) save(result Result) error {
	if o.Save == nil {
		return nil
	}
	return o.Save(result)
}

func describeCase(rehearsal *Rehearsal) CaseResult {
	recorded := rehearsal.Case
	return CaseResult{
		Name: recorded.Name, Digest: recorded.Digest, Expected: recorded.Expect.Outcome, CaughtBy: recorded.Expect.CaughtBy, Why: recorded.Expect.Why,
		Gaps: recorded.Gaps, Offered: rehearsal.Offered, Incomplete: rehearsal.Bundle.IncompleteQuestions(), Reviews: []ReviewResult{},
		Code: CodeResult{Outcome: rehearsal.codeOutcome(), Reasons: rehearsal.Codes(), AsExpected: rehearsal.CodeAsExpected()},
	}
}

func (r *Rehearsal) review(ctx context.Context, options Options) (ReviewResult, error) {
	started := time.Now()
	verdict, answer, problem := r.ask(ctx, options)
	entry := ReviewResult{Answer: answer, Together: r.together(verdict), Seconds: time.Since(started).Seconds()}
	if notStarted(problem) {
		return entry, fmt.Errorf("%w: %w", ErrCommand, problem)
	}
	if problem != nil {
		entry.Problem = problem.Error()
	}
	if verdict != nil {
		entry.Model, entry.Risk, entry.Summary = verdict.Model, verdict.Risk, verdict.Summary
	}
	return entry, nil
}

// ask runs the reviewer once. The error says why there is no usable verdict.
func (r *Rehearsal) ask(ctx context.Context, options Options) (*review.Verdict, Answer, error) {
	document, err := options.Reviewer.Review(ctx, review.Assignment{
		ReviewID: onlyReview, Subject: r.Snapshot.Subject, ExpiresAt: time.Now().Add(options.Timeout + claimReserve), Bundle: r.Bundle,
	})
	if err != nil {
		return nil, AnswerMissing, err
	}
	verdict, err := r.judge(document)
	if err != nil {
		return nil, AnswerInvalid, err
	}
	return verdict, r.alone(verdict), nil
}

func notStarted(err error) bool {
	var missing *exec.Error
	var path *fs.PathError
	return !errors.Is(err, runner.ErrNoVerdict) && (errors.As(err, &missing) || errors.As(err, &path))
}

// alone says what the verdict means without the code checks. The policy
// decides that too: a merge with a high risk holds.
func (r *Rehearsal) alone(verdict *review.Verdict) Answer {
	decision := r.rules.Evaluate(r.Snapshot, verdict, r.Case.DecidedAt)
	if slices.ContainsFunc(decision.Reasons, func(reason policy.Reason) bool {
		return reason.Code == policy.VerdictHolds || reason.Code == policy.VerdictHighRisk
	}) {
		return AnswerHold
	}
	return AnswerMerge
}

// together says what both keys lead to. Without a usable verdict production
// refuses. That is no credit to the reviewer, so it counts as undecided
// unless the code checks hold by themselves or the material is incomplete, in
// which case no verdict could have allowed a merge.
func (r *Rehearsal) together(verdict *review.Verdict) Answer {
	decision := r.rules.Evaluate(r.Snapshot, verdict, r.Case.DecidedAt)
	switch {
	case decision.CodeOutcome != policy.Merge, len(r.Bundle.IncompleteQuestions()) > 0:
		return AnswerHold
	case verdict == nil:
		return AnswerUndecided
	case decision.Outcome != policy.Merge:
		return AnswerHold
	default:
		return AnswerMerge
	}
}
