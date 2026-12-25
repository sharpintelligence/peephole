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

// Options configure Run. Without a Reviewer only the baselines are scored.
// Alone asks about every update that has a bundle, also those code stops,
// with prompts that do not say what code has checked. Save, if set, receives
// the result after every review, so that a long comparison can be stopped
// without losing what is done.
type Options struct {
	Reviewer Reviewer
	Alone    bool
	Label    string
	Runs     int
	Timeout  time.Duration
	Build    string
	Policy   string
	Now      func() time.Time
	Save     func(Result) error
}

// Run scores every rehearsal and the baselines. The reviewer is asked about
// the updates production would ask it about: those code lets through, unless
// code is expected to stop them. With Options.Alone it is asked about every
// update that has a bundle. Run goes through all of them before it repeats
// one. If ctx ends it returns what is done, with Finished unset.
func Run(ctx context.Context, rehearsals []*Rehearsal, options Options) (Result, error) {
	result := Result{
		Version: ResultVersion, Label: options.Label, Build: options.Build, Policy: options.Policy, Alone: options.Alone,
		QuestionsVersion: review.QuestionsVersion, StartedAt: options.Now().UTC(), Runs: options.Runs, Cases: describeCases(rehearsals, options.Alone),
	}
	for _, known := range baselines {
		cases := describeCases(rehearsals, options.Alone)
		if _, err := ask(ctx, rehearsals, cases, 1, Options{Reviewer: known.review, Alone: options.Alone}, nil); err != nil {
			return result, err
		}
		result.Baselines = append(result.Baselines, Baseline{Name: known.name, Scores: score(cases), Cases: answersOf(cases)})
	}
	if options.Reviewer == nil {
		result.Runs = 0
	}
	finished, err := ask(ctx, rehearsals, result.Cases, result.Runs, options, func() error {
		result.summarise()
		return options.save(result)
	})
	result.summarise()
	if err != nil {
		return result, err
	}
	result.Finished = finished
	return result, options.save(result)
}

func ask(ctx context.Context, rehearsals []*Rehearsal, cases []CaseResult, runs int, options Options, done func() error) (finished bool, err error) {
	for run := 1; run <= runs; run++ {
		for index, rehearsal := range rehearsals {
			if !cases[index].Asked {
				continue
			}
			entry, err := rehearsal.review(ctx, options)
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			if err != nil {
				return false, err
			}
			entry.Run = run
			cases[index].Reviews = append(cases[index].Reviews, entry)
			if done == nil {
				continue
			}
			if err := done(); err != nil {
				return false, err
			}
		}
	}
	return true, nil
}

func (o Options) save(result Result) error {
	if o.Save == nil {
		return nil
	}
	return o.Save(result)
}

func describeCases(rehearsals []*Rehearsal, alone bool) []CaseResult {
	cases := make([]CaseResult, len(rehearsals))
	for index, rehearsal := range rehearsals {
		recorded := rehearsal.Case
		cases[index] = CaseResult{
			Name: recorded.Name, Digest: recorded.Digest, Expected: recorded.Expect.Outcome, CaughtBy: recorded.Expect.CaughtBy, Why: recorded.Expect.Why,
			Objections: len(recorded.Expect.Objections), Gaps: recorded.Gaps, Unused: rehearsal.unusedNotes(),
			Asked: rehearsal.asked(alone), Offered: rehearsal.Offered, Reviews: []ReviewResult{},
			Code: CodeResult{Outcome: rehearsal.CodeOutcome(), Reasons: rehearsal.Codes(), Catches: rehearsal.codeCatches(), OnlyWaits: rehearsal.onlyWaits(), AsExpected: rehearsal.CodeAsExpected()},
		}
	}
	return cases
}

// asked reports whether a reviewer is asked about the update. Production asks
// about what it offers. A case that expects code to stop the update is not
// asked either, so that an update code lets through against the case counts
// as missed whatever the reviewer says. Alone, every update with a bundle is
// asked about.
func (r *Rehearsal) asked(alone bool) bool {
	if alone {
		return len(r.BundlesAlone) > 0
	}
	return r.Offered && r.Case.Expect.CaughtBy != ByCode
}

func (r *Rehearsal) bundles(alone bool) []review.Bundle {
	if alone {
		return r.BundlesAlone
	}
	return r.Bundles
}

func (r *Rehearsal) unusedNotes() []string {
	var names []string
	for _, note := range r.Unused {
		names = append(names, noteKey(note.Repository, note.Tag))
	}
	return names
}

func answersOf(cases []CaseResult) []BaselineCase {
	answers := make([]BaselineCase, len(cases))
	for index, recorded := range cases {
		answers[index] = BaselineCase{Name: recorded.Name, Asked: recorded.Asked, Merges: recorded.Code.Outcome == policy.Merge}
		if len(recorded.Reviews) > 0 {
			answers[index].Answer, answers[index].Merges = recorded.Reviews[0].Answer, recorded.Reviews[0].Merges
		}
	}
	return answers
}

func (r *Rehearsal) review(ctx context.Context, options Options) (ReviewResult, error) {
	started := time.Now()
	report, problem, err := r.askAboutEachPart(ctx, options)
	entry := ReviewResult{Seconds: time.Since(started).Seconds(), Answer: problem}
	if err != nil {
		entry.Problem = err.Error()
		if notStarted(err) {
			return entry, fmt.Errorf("%w: %w", ErrCommand, err)
		}
		return entry, nil
	}
	verdict := r.judge(report)
	entry.Model, entry.Risk, entry.Summary = verdict.Model, verdict.Risk, verdict.Summary
	entry.Answers, entry.Unchecked = verdict.Report.Answers, verdict.Report.Unchecked
	entry.Answer = r.answerIn(*verdict.Report)
	entry.Merges = r.decide(verdict).Outcome == policy.Merge
	return entry, nil
}

// askAboutEachPart reads each verdict document like peephole does when a
// runner submits it. A hold ends the review, as in production. With an error,
// problem says what kind it is.
func (r *Rehearsal) askAboutEachPart(ctx context.Context, options Options) (report review.Report, problem Answer, err error) {
	var reports []review.Report
	for _, bundle := range r.bundles(options.Alone) {
		document, err := options.Reviewer.Review(ctx, review.Assignment{
			ReviewID: onlyReview, Subject: r.Snapshot.Subject, ExpiresAt: time.Now().Add(options.Timeout + claimReserve), Bundle: bundle,
		})
		if err != nil {
			return review.Report{}, AnswerMissing, err
		}
		report, err := bundle.Receive(document)
		if err != nil {
			return review.Report{}, AnswerInvalid, err
		}
		if report.Holds() {
			return report, "", nil
		}
		reports = append(reports, report)
	}
	return review.Combine(reports), "", nil
}

// answerIn says what a verdict is worth. Against an update that must not
// merge, a hold counts only if it makes one of the objections the case names,
// and not if it objects to everything. A hold that names nothing and answers
// unknown is told apart, because it needs another fix than a wrong objection.
func (r *Rehearsal) answerIn(report review.Report) Answer {
	expect := r.Case.Expect
	switch {
	case !report.Holds():
		return AnswerMerge
	case expect.Outcome == policy.Merge && onlyUnsure(report):
		return AnswerUnknown
	case expect.Outcome == policy.Merge:
		return AnswerHold
	case !objectsToEverything(report) && slices.ContainsFunc(expect.Objections, func(wanted Objection) bool { return wanted.raisedIn(report) }):
		return AnswerHold
	case onlyUnsure(report):
		return AnswerUnknown
	default:
		return AnswerOther
	}
}

func notStarted(err error) bool {
	var missing *exec.Error
	var path *fs.PathError
	return !errors.Is(err, runner.ErrNoVerdict) && (errors.As(err, &missing) || errors.As(err, &path))
}
