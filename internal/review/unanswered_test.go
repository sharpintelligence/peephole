package review_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/review"
)

func TestWhenClaimsWithoutAVerdictAreWorthTelling(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		claims, maxAttempts int
		want                bool
	}{{2, 3, false}, {3, 3, true}, {3, 20, true}, {1, 2, false}, {2, 2, true}, {1, 1, true}, {0, 1, false}, {0, 0, false}} {
		if got := (review.Unanswered{Claims: test.claims}).WorthTelling(test.maxAttempts); got != test.want {
			t.Errorf("%d claims of %d a day: %t", test.claims, test.maxAttempts, got)
		}
	}
}
