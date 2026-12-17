package policy

import (
	"slices"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

var (
	endsByWaiting   = []Code{Soaking}
	endsWithVerdict = []Code{VerdictMissing, VerdictStale, VerdictMalformed, VerdictExpired}
)

// AwaitsReview reports whether a reviewer's verdict is the only thing missing,
// apart from waiting for the soak to end. A change that anything else stands
// in the way of is not worth a reviewer's time.
func (d Decision) AwaitsReview() bool {
	needed := false
	for _, reason := range d.Reasons {
		switch {
		case slices.Contains(endsWithVerdict, reason.Code):
			needed = true
		case !slices.Contains(endsByWaiting, reason.Code):
			return false
		}
	}
	return needed
}

var obstacleCodes = map[review.ObstacleKind]Code{
	review.IncompleteMaterial: ReviewImpossible,
	review.PinLeftBehind:      PinLeftBehind,
	review.SourceTagMoved:     SourceTagMoved,
}

// WithObstacles returns the decision for a change that is not given to a
// reviewer, because code already found something against it or because what
// there is to read can never be complete. It goes to a person.
func (d Decision) WithObstacles(obstacles []review.Obstacle) Decision {
	d.Reasons = slices.Clone(d.Reasons)
	for _, obstacle := range obstacles {
		d.Reasons = append(d.Reasons, Reason{Code: obstacleCodes[obstacle.Kind], Outcome: NeedsPerson, Detail: obstacle.Detail})
	}
	d.Outcome = worst(d.Reasons)
	return d
}

// Broken is the decision for a change that peephole failed to examine. What
// went wrong is in its log, because it can hold text of the change.
func (p *Policy) Broken(subject facts.Subject, now time.Time) Decision {
	return Decision{
		Subject: subject, Outcome: Hold, CodeOutcome: Hold, PolicyVersion: p.digest, DecidedAt: now,
		Reasons: []Reason{{Code: InternalError, Outcome: Hold, Detail: "peephole failed while it examined this pull request; its log has the details"}},
	}
}

// WithChangedBase returns the decision for a change whose merge into the
// current base branch cannot be foreseen. It ends when the bot rebases it.
func (d Decision) WithChangedBase(why string) Decision {
	d.Reasons = append(slices.Clone(d.Reasons), Reason{Code: BaseChanged, Outcome: Hold, Detail: why})
	d.Outcome, d.ExpiresAt = worst(d.Reasons), nil
	return d
}

// WithoutApproval returns the decision without the effect of a reviewer's
// approval, which may no longer fit the repository. Other decisions stay as
// they are.
func (d Decision) WithoutApproval(why string) Decision {
	return d.withoutMerge(Reason{Code: VerdictStale, Outcome: Hold, Detail: why})
}

// AfterFailure returns the decision for a change on which peephole failed the
// last time. It is approved only after one examination without a failure.
func (d Decision) AfterFailure() Decision {
	return d.withoutMerge(Reason{Code: Recovering, Outcome: Hold, Detail: "peephole failed on this pull request the last time; it can approve at the next poll"})
}

// WithRefusedMerge returns the decision for a change whose merge was asked for
// and refused. If it does not pass by itself, it needs a person.
func (d Decision) WithRefusedMerge(passes bool, why string) Decision {
	outcome := NeedsPerson
	if passes {
		outcome = Hold
	}
	return d.withoutMerge(Reason{Code: MergeRefused, Outcome: outcome, Detail: why})
}

// WithMergeBefore returns the decision for a change that was merged before.
// That it is proposed again means that somebody took it back.
func (d Decision) WithMergeBefore(why string) Decision {
	return d.withoutMerge(Reason{Code: MergedBefore, Outcome: NeedsPerson, Detail: why})
}

// WithUnsettledMerge returns the decision for a change while it is not known
// whether the same update was merged already.
func (d Decision) WithUnsettledMerge(why string) Decision {
	return d.withoutMerge(Reason{Code: MergeUnsettled, Outcome: Hold, Detail: why})
}

func (d Decision) withoutMerge(reason Reason) Decision {
	if d.Outcome != Merge {
		return d
	}
	d.Reasons = append(slices.Clone(d.Reasons), reason)
	d.Outcome, d.ExpiresAt = worst(d.Reasons), nil
	return d
}

// HoldsSecrets reports whether a path looks like one that secrets are kept in.
func HoldsSecrets(path string) bool {
	return len(matchingPaths([]string{path}, secretPaths)) > 0
}
