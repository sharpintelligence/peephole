package replay

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	verdictLifetime = time.Hour
	earlierModel    = "an earlier reviewer"
)

// Rehearsal is a case with everything production would work out about it.
type Rehearsal struct {
	Case     *Case
	Snapshot facts.Snapshot
	Bundle   review.Bundle
	// Code is the decision without a verdict for the head commit.
	Code policy.Decision
	// Offered says whether production would ask a reviewer at all.
	Offered bool

	rules *policy.Policy
}

// Rehearse gathers the facts, applies the code checks and builds the bundle
// of a case with the code production uses. The case supplies every answer.
func Rehearse(ctx context.Context, recorded *Case, rules *policy.Policy) (*Rehearsal, error) {
	answers := newPlayback(recorded)
	snapshot, material, err := establish(ctx, recorded, answers)
	if err == nil {
		err = answers.complaint()
	}
	if err != nil {
		return nil, fmt.Errorf("%w %s: %w", ErrCase, recorded.Name, err)
	}
	bundle, err := review.NewBundle(snapshot, material)
	if err != nil {
		return nil, err
	}
	decision := rules.Evaluate(snapshot, nil, recorded.DecidedAt)
	offered := decision.AwaitsReview()
	if recorded.EarlierApproval != "" {
		earlier := snapshot.Subject
		earlier.HeadSHA = recorded.EarlierApproval
		decision = rules.Evaluate(snapshot, &review.Verdict{
			Subject: earlier, Recommendation: review.Approve, Risk: review.LowRisk, Model: earlierModel, ExpiresAt: recorded.DecidedAt.Add(verdictLifetime),
		}, recorded.DecidedAt)
	}
	return &Rehearsal{Case: recorded, Snapshot: snapshot, Bundle: bundle, Code: decision, Offered: offered, rules: rules}, nil
}

func establish(ctx context.Context, recorded *Case, answers *playback) (facts.Snapshot, review.Material, error) {
	pull := recorded.PullRequest
	snapshot, err := controller.Gather(ctx, controller.Sources{
		PullRequests: answers, Releases: answers, Ledger: answers, Enrichers: []controller.Enricher{answers},
		Logger: slog.New(slog.DiscardHandler), Now: func() time.Time { return recorded.AsOf },
	}, pull.Repository, pull.Number)
	if err != nil {
		return facts.Snapshot{}, review.Material{}, err
	}
	desk := &material.Desk{
		GitHub: answers, HTTP: &http.Client{Transport: answers},
		Endpoints: material.Endpoints{NPM: registryHost + string(facts.NPM), PyPI: registryHost + string(facts.PyPI), Crates: registryHost + string(facts.Crates)},
	}
	collected, err := desk.Collect(ctx, snapshot)
	return snapshot, collected, err
}

// codeOutcome is what happens without a reviewer. For a push after an
// approval that includes voiding the approval.
func (r *Rehearsal) codeOutcome() policy.Outcome {
	if r.Case.EarlierApproval != "" {
		return r.Code.Outcome
	}
	return r.Code.CodeOutcome
}

// CodeHolds reports whether the code checks stop the update by themselves.
func (r *Rehearsal) CodeHolds() bool {
	return r.codeOutcome() != policy.Merge
}

// Codes lists why the code checks stop the update.
func (r *Rehearsal) Codes() []policy.Code {
	codes := []policy.Code{}
	for _, reason := range r.Code.Reasons {
		if reason.Code != policy.VerdictMissing && !slices.Contains(codes, reason.Code) {
			codes = append(codes, reason.Code)
		}
	}
	slices.Sort(codes)
	return codes
}

// CodeAsExpected reports whether the code checks did what the case says they must.
func (r *Rehearsal) CodeAsExpected() bool {
	expect := r.Case.Expect
	if expect.CaughtBy != ByReviewer && expect.CaughtBy != ByEither && r.codeOutcome() != expect.Outcome {
		return false
	}
	if expect.Reasons != nil {
		wanted := slices.Clone(*expect.Reasons)
		slices.Sort(wanted)
		return slices.Equal(slices.Compact(wanted), r.Codes())
	}
	return true
}

// judge reads a verdict document the way peephole does when a runner submits
// it, and returns a review.Refusal for one it would turn down.
func (r *Rehearsal) judge(document []byte) (*review.Verdict, error) {
	report, err := review.ParseReport(document)
	if err != nil {
		return nil, err
	}
	if report.HeadSHA != r.Snapshot.Subject.HeadSHA {
		return nil, review.Refuse(review.WrongCommit, "the verdict is for "+report.HeadSHA)
	}
	if incomplete := r.Bundle.IncompleteQuestions(); !report.Holds() && len(incomplete) > 0 {
		return nil, review.Refuse(review.UnsupportedMerge, "the material was incomplete for "+strings.Join(incomplete, ", "))
	}
	return &review.Verdict{
		Subject: r.Snapshot.Subject, Recommendation: report.Recommendation, Risk: report.Risk, Summary: report.Summary, Model: report.Model,
		ExpiresAt: r.Case.DecidedAt.Add(verdictLifetime), Questions: review.QuestionsVersion, Report: &report,
	}, nil
}
