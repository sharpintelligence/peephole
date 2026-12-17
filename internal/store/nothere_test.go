package store_test

import (
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func TestTheStoreItselfLooksForTheLineBehindAMigrationElsewhere(t *testing.T) {
	t.Parallel()

	live := store.LiveHead{HeadSHA: storetest.Head, BaseBranch: "main", Open: true}
	for source, allowed := range map[string]bool{"deploy/web.yaml:2": true, "deploy/web.yaml:1": false, "deploy/web.yaml:3": false, "https://github.com/acme/web/releases/tag/1.2.4": false} {
		for _, recommendation := range []review.Recommendation{review.Approve, review.Hold} {
			d := newDesk(t)
			assignment := d.claim(t)
			report := review.Report{
				HeadSHA: storetest.Head, Recommendation: recommendation, Risk: review.LowRisk, Model: "test",
				Answers: map[review.Question]review.Answer{review.Migrations: {Reply: review.NotHere, Claims: []review.Claim{{Text: "Another store.", Sources: []string{source}}}}},
			}
			_, err := d.database.SubmitVerdict(t.Context(), assignment.VerdictToken, assignment.ReviewID, report, live, time.Hour)
			if want := allowed || recommendation == review.Hold; want != (err == nil) || !want && !refusedWith(err, review.UnsupportedMerge) {
				t.Errorf("%s, %s: error = %v", source, recommendation, err)
			}
		}
	}
}
