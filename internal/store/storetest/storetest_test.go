package storetest_test

import (
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func TestEachTestHasItsOwnReviews(t *testing.T) {
	t.Parallel()

	limits := store.ClaimLimits{Lifetime: time.Minute, MaxAttempts: 1, PerRunner: 1}
	database, databaseURL := storetest.OpenWithURL(t)
	storetest.Offer(t, database, storetest.Snapshot(7))
	var rows int
	if err := storetest.Pool(t, databaseURL).QueryRow(t.Context(), `SELECT count(*) FROM reviews`).Scan(&rows); err != nil || rows != 1 {
		t.Errorf("%d reviews, %v", rows, err)
	}
	if offers, err := storetest.Open(t).Offers(t.Context(), limits); err != nil || len(offers) != 0 {
		t.Errorf("another schema offers %+v, %v", offers, err)
	}
	if storetest.Report()["head_sha"] != storetest.Snapshot(7).Subject.HeadSHA {
		t.Error("the report is for another commit")
	}
}
