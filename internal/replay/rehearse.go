package replay

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/imagescan"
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

	rules     *policy.Policy
	obstacles []review.Obstacle
}

// Rehearse gathers the facts, applies the code checks and builds the bundle
// of a case with the code production uses. The case supplies every answer.
func Rehearse(ctx context.Context, recorded *Case, rules *policy.Policy) (*Rehearsal, error) {
	answers := newPlayback(recorded)
	snapshot, prepared, err := establish(ctx, recorded, rules, answers)
	if err == nil {
		err = answers.complaint()
	}
	if err != nil {
		return nil, fmt.Errorf("%w %s: %w", ErrCase, recorded.Name, err)
	}
	r := &Rehearsal{Case: recorded, Snapshot: snapshot, Bundle: prepared.Bundle, rules: rules}
	if rules.Evaluate(r.renewed(), nil, recorded.DecidedAt).AwaitsReview() {
		r.obstacles = prepared.Obstacles
		r.Offered = len(r.obstacles) == 0
	}
	var earlier *review.Verdict
	if recorded.EarlierApproval != "" {
		subject := snapshot.Subject
		subject.HeadSHA = recorded.EarlierApproval
		earlier = &review.Verdict{
			Subject: subject, Recommendation: review.Approve, Risk: review.LowRisk, Model: earlierModel, ExpiresAt: recorded.DecidedAt.Add(verdictLifetime),
		}
	}
	r.Code = r.decide(earlier)
	return r, nil
}

// decide is what production concludes. An update that can never have
// complete material goes to a person, as when it would be offered to a reviewer.
func (r *Rehearsal) decide(verdict *review.Verdict) policy.Decision {
	decision := r.rules.Evaluate(r.renewed(), verdict, r.Case.DecidedAt)
	if len(r.obstacles) > 0 {
		return decision.WithObstacles(r.obstacles)
	}
	return decision
}

// renewed returns the facts at the time of the decision. Production scans
// again every day, so the data of a scan does not age in between.
func (r *Rehearsal) renewed() facts.Snapshot {
	snapshot := r.Snapshot
	if snapshot.Advisories == nil {
		return snapshot
	}
	updates := slices.Clone(snapshot.Advisories.Updates)
	for index := range updates {
		updates[index].DataFrom = updates[index].DataFrom.Add(r.Case.DecidedAt.Sub(r.Case.AsOf))
	}
	snapshot.Advisories = &facts.AdvisoryReport{Updates: updates}
	return snapshot
}

// withoutReviewer is the outcome of a decision apart from a missing verdict.
func withoutReviewer(decision policy.Decision) policy.Outcome {
	outcome := policy.Merge
	for _, reason := range decision.Reasons {
		switch {
		case reason.Outcome == policy.NeedsPerson:
			return policy.NeedsPerson
		case reason.Code != policy.VerdictMissing:
			outcome = policy.Hold
		}
	}
	return outcome
}

func establish(ctx context.Context, recorded *Case, rules *policy.Policy, answers *playback) (facts.Snapshot, material.Preparation, error) {
	pull := recorded.PullRequest
	logger := slog.New(slog.DiscardHandler)
	scanner := &advisory.Enricher{Images: &imagescan.Source{Scans: answers}, Files: answers, Logger: logger}
	snapshot, err := controller.Gather(ctx, controller.Sources{
		PullRequests: answers, Releases: answers, Ledger: answers, Enrichers: []controller.Enricher{scanner},
		Logger: logger, Now: func() time.Time { return recorded.AsOf },
	}, pull.Repository, pull.Number)
	if err != nil {
		return facts.Snapshot{}, material.Preparation{}, err
	}
	prepared, err := (&material.Desk{GitHub: answers, Policy: rules}).Prepare(ctx, snapshot)
	return snapshot, prepared, err
}

// CodeOutcome is what happens without a reviewer. For a push after an
// approval that includes voiding the approval.
func (r *Rehearsal) CodeOutcome() policy.Outcome {
	return withoutReviewer(r.Code)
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
	if expect.CaughtBy != ByReviewer && expect.CaughtBy != ByEither && r.CodeOutcome() != expect.Outcome {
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
	report, err := review.ParseReport(document, r.Bundle.Asked())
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
