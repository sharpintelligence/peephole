package policy

import (
	"slices"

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

// HoldsSecrets reports whether a path looks like one that secrets are kept in.
func HoldsSecrets(path string) bool {
	return len(matchingPaths([]string{path}, secretPaths)) > 0
}
