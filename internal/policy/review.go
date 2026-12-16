package policy

import "slices"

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

// ReviewImpossible returns the decision for a change that no reviewer can
// approve, because what there is to read can never be complete. It goes to a
// person, instead of to a reviewer who could only hold it.
func (d Decision) ReviewImpossible(obstacles []string) Decision {
	d.Reasons = slices.Clone(d.Reasons)
	for _, obstacle := range obstacles {
		d.Reasons = append(d.Reasons, Reason{Code: ReviewImpossible, Outcome: NeedsPerson, Detail: obstacle})
	}
	d.Outcome = worst(d.Reasons)
	return d
}

// HoldsSecrets reports whether a path looks like one that secrets are kept in.
func HoldsSecrets(path string) bool {
	return len(matchingPaths([]string{path}, secretPaths)) > 0
}
