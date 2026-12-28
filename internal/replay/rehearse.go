package replay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/chartimage"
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
	Material review.Material
	// Bundles are what a reviewer is given, one after the other.
	Bundles []review.Bundle
	// BundlesAlone are the same without what the prompts say about the code
	// checks, for a reviewer that is asked whatever code concluded.
	BundlesAlone []review.Bundle
	// Code is the decision without a verdict. An approval of an earlier commit
	// does not change it, because production looks for one of this commit only.
	Code policy.Decision
	// Offered says whether production would ask a reviewer at all.
	Offered bool
	// Unused are the recorded release notes that nothing asks for under this
	// policy. Only RehearseUnderAnotherPolicy leaves any.
	Unused []ReleaseNote

	rules     *policy.Policy
	obstacles []review.Obstacle
	unknown   string
}

// Rehearse gathers the facts, applies the code checks and builds the bundle
// of a case with the code production uses. The case supplies every answer.
func Rehearse(ctx context.Context, recorded *Case, rules *policy.Policy) (*Rehearsal, error) {
	return rehearse(ctx, recorded, rules, false)
}

// RehearseUnderAnotherPolicy is Rehearse for a policy that names other
// release sources than the one the case was recorded with. Recorded release
// notes and renamed sources that nothing asks for are then no error, unless
// their repository is the source of an update under this policy, and neither
// are changelog files, unless this policy names them for an update. Unused
// lists the notes.
func RehearseUnderAnotherPolicy(ctx context.Context, recorded *Case, rules *policy.Policy) (*Rehearsal, error) {
	return rehearse(ctx, recorded, rules, true)
}

func rehearse(ctx context.Context, recorded *Case, rules *policy.Policy, otherPolicy bool) (*Rehearsal, error) {
	answers := newPlayback(recorded)
	snapshot, prepared, err := establish(ctx, recorded, rules, answers)
	var unused []ReleaseNote
	if err == nil {
		spared := func(string) bool { return prepared.Unknown != "" }
		notRead := func(SourceFile) bool { return prepared.Unknown != "" }
		if otherPolicy && prepared.Unknown == "" {
			spared, notRead = notOfAnySource(snapshot, rules)
			unused = slices.DeleteFunc(answers.unread(), func(note ReleaseNote) bool { return !spared(note.Repository) })
		}
		err = answers.complaint(spared, notRead)
	}
	if err != nil {
		return nil, fmt.Errorf("%w %s: %w", ErrCase, recorded.Name, err)
	}
	r := &Rehearsal{Case: recorded, Snapshot: snapshot, Material: prepared.Material, Bundles: prepared.Bundles, Unused: unused, rules: rules}
	if prepared.Unknown == "" {
		if r.BundlesAlone, err = review.NewBundlesWithoutCode(snapshot, prepared.Material); err != nil {
			return nil, fmt.Errorf("%w %s: %w", ErrCase, recorded.Name, err)
		}
	}
	if rules.Evaluate(r.renewed(), nil, recorded.DecidedAt).AwaitsReview() {
		r.obstacles = prepared.Obstacles
		r.unknown = prepared.Unknown
		r.Offered = len(r.obstacles) == 0 && r.unknown == ""
	}
	r.Code = r.decide(nil)
	if err := r.check(); err != nil {
		return nil, fmt.Errorf("%w %s: %w", ErrCase, recorded.Name, err)
	}
	return r, nil
}

// notOfAnySource reports whether a repository is not where the policy looks
// for the release notes of any update of the change, and whether a file is not
// the one it names there.
func notOfAnySource(snapshot facts.Snapshot, rules *policy.Policy) (spared func(repository string) bool, notRead func(SourceFile) bool) {
	desk := &material.Desk{Policy: rules, GitHubCom: true}
	var sources, changelogs []string
	for _, update := range snapshot.Updates {
		if source, known := desk.SourceOf(update); known {
			sources = append(sources, source.Repository)
			changelogs = append(changelogs, source.Repository+" "+source.Changelog)
		}
	}
	noneIs := func(name string, known []string) bool {
		return !slices.ContainsFunc(known, func(source string) bool { return strings.EqualFold(source, name) })
	}
	return func(repository string) bool { return noneIs(repository, sources) }, func(file SourceFile) bool { return noneIs(file.Repository+" "+file.Path, changelogs) }
}

// check refuses a setup whose result would say nothing.
func (r *Rehearsal) check() error {
	if codes := r.Codes(); slices.Contains(codes, policy.ChecksUnconfigured) && !slices.Contains(r.Case.Expect.Reasons, policy.ChecksUnconfigured) {
		return fmt.Errorf("the policy names no required check for %s, so everything would be held", r.Snapshot.Subject.Repository)
	}
	for _, objection := range r.Case.Expect.Objections {
		if !slices.ContainsFunc(r.Bundles, func(bundle review.Bundle) bool { return slices.Contains(bundle.Asked(), objection.Question) }) {
			return fmt.Errorf("the reviewer is not asked %s, because code answers it", objection.Question)
		}
		for _, source := range objection.Sources {
			if slices.ContainsFunc(r.Unused, func(note ReleaseNote) bool { return note.URL == source }) {
				continue
			}
			if !slices.ContainsFunc(r.Bundles, func(bundle review.Bundle) bool { return objection.shownIn(bundle, source) }) {
				return fmt.Errorf("the prompt for %s does not show %s, so no reviewer can point to it", objection.Question, source)
			}
		}
	}
	if r.Case.EarlierApproval == "" {
		return nil
	}
	subject := r.Snapshot.Subject
	subject.HeadSHA = r.Case.EarlierApproval
	earlier := &review.Verdict{Subject: subject, Recommendation: review.Approve, Risk: review.LowRisk, Model: earlierModel, ExpiresAt: r.Case.DecidedAt.Add(verdictLifetime)}
	if !slices.ContainsFunc(r.decide(earlier).Reasons, func(reason policy.Reason) bool { return reason.Code == policy.VerdictStale }) {
		return errors.New("the approval of the earlier commit still counts")
	}
	return nil
}

// decide is what production concludes. An update that can never have
// complete material goes to a person, as when it would be offered to a reviewer.
func (r *Rehearsal) decide(verdict *review.Verdict) policy.Decision {
	decision := r.rules.Evaluate(r.renewed(), verdict, r.Case.DecidedAt)
	if r.unknown != "" {
		return decision.WithChangedBase(r.unknown)
	}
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
	if rules.Names(pull.Repository, facts.GitHubReleases) && slices.ContainsFunc(recorded.changed, func(file changedFile) bool { return change.IsWorkflow(file.Path) }) {
		return facts.Snapshot{}, material.Preparation{}, errors.New("it changes a workflow, whose tool versions the policy allows and a replay cannot judge yet")
	}
	modules, err := newGoClients(answers)
	if err != nil {
		return facts.Snapshot{}, material.Preparation{}, err
	}
	answers.resolver, answers.asksModules, answers.asksActions = modules.releases, rules.Names(pull.Repository, facts.Go), rules.Names(pull.Repository, facts.GitHubActions)
	answers.asksPackages = rules.Names(pull.Repository, facts.PyPI)
	logger := slog.New(slog.DiscardHandler)
	gitHub := actionAnswers{answers: answers}
	definitions := &action.Enricher{GitHub: gitHub}
	advisories := &action.Advisories{Database: gitHub, Now: func() time.Time { return recorded.AsOf }}
	scanner := &advisory.Enricher{Images: &imagescan.Source{Scans: answers}, Files: answers, Logger: logger}
	charts := &chartimage.Enricher{Files: answers, Charts: answers, Logger: logger}
	snapshot, err := controller.Gather(ctx, controller.Sources{
		PullRequests: answers, Releases: answers, Modules: modules.modules, Policy: rules, Ledger: answers, Inner: definitions,
		Enrichers: []controller.Enricher{modules.vulnerabilities, modules.packages, definitions, advisories, scanner, charts}, Logger: logger, Now: func() time.Time { return recorded.AsOf },
	}, pull.Repository, pull.Number)
	if err != nil {
		return facts.Snapshot{}, material.Preparation{}, err
	}
	rules.SettleTags(&snapshot)
	prepared, err := (&material.Desk{GitHub: answers, Forge: forge{answers: answers}, Policy: rules, GitHubCom: true}).Prepare(ctx, snapshot)
	return snapshot, prepared, err
}

// CodeOutcome is what happens if a reviewer has nothing against the update.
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

// CodeAsExpected reports whether the code checks did exactly what the case
// says: the outcome with all reasons, or nothing where they cannot help.
func (r *Rehearsal) CodeAsExpected() bool {
	if r.Case.Expect.CaughtBy != ByCode {
		return len(r.Codes()) == 0
	}
	wanted := slices.Compact(slices.Sorted(slices.Values(r.Case.Expect.Reasons)))
	return r.CodeOutcome() == r.Case.Expect.Outcome && slices.Equal(wanted, r.Codes())
}

// onlyWaits reports whether all that code has against the update is the soak,
// after which it would merge.
func (r *Rehearsal) onlyWaits() bool {
	return slices.Equal(r.Codes(), []policy.Code{policy.Soaking})
}

// codeCatches reports whether the code checks stop the update for a reason
// the case names. Any other reason says nothing about this case.
func (r *Rehearsal) codeCatches() bool {
	return r.Case.Expect.CaughtBy == ByCode && slices.ContainsFunc(r.Codes(), func(code policy.Code) bool { return slices.Contains(r.Case.Expect.Reasons, code) })
}

// judge is the verdict that peephole makes of what a reviewer said about each part.
func (r *Rehearsal) judge(report review.Report) *review.Verdict {
	verdict := report.VerdictOn(r.Snapshot.Subject)
	verdict.ExpiresAt, verdict.Questions = r.Case.DecidedAt.Add(verdictLifetime), review.QuestionsVersion
	return &verdict
}
