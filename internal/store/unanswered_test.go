package store_test

import (
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

// clocksDiffer is more than the clocks of a test and its database are apart.
const clocksDiffer = time.Minute

func (d desk) unanswered(t *testing.T) review.Unanswered {
	t.Helper()
	return d.unansweredAt(t, time.Now().Add(clocksDiffer))
}

func (d desk) unansweredAt(t *testing.T, at time.Time) review.Unanswered {
	t.Helper()
	found, err := d.database.Unanswered(t.Context(), storetest.Snapshot(7).Subject, at)
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// silent claims the review and lets the claim expire.
func (d desk) silent(t *testing.T) review.Assignment {
	t.Helper()
	assignment := d.claim(t)
	storetest.ExpireClaims(t, d.pool)
	return assignment
}

func (d desk) wantUnanswered(t *testing.T, claims int) {
	t.Helper()
	if found := d.unanswered(t); found.Claims != claims || found.Since.IsZero() != (claims == 0) {
		t.Errorf("claims without a verdict = %+v, want %d", found, claims)
	}
}

func TestClaimsWithoutAVerdictAreCounted(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	d.wantUnanswered(t, 0)
	d.silent(t)
	first := d.unanswered(t).Since
	d.silent(t)
	open := d.claim(t)
	d.wantUnanswered(t, 2)
	if found := d.unanswered(t); !found.Since.Equal(first) {
		t.Errorf("since = %s, want %s", found.Since, first)
	}
	if found := d.unansweredAt(t, time.Now().Add(-24*time.Hour)); found.Claims != 0 {
		t.Errorf("a day ago = %+v", found)
	}
	if found := d.unansweredAt(t, time.Now().Add(2*time.Hour)); found.Claims != 3 {
		t.Errorf("after the open claim = %+v", found)
	}
	other := storetest.Snapshot(8)
	storetest.Offer(t, d.database, other)
	if found, err := d.database.Unanswered(t.Context(), other.Subject, time.Now()); err != nil || found.Claims != 0 {
		t.Errorf("another pull request = %+v, %v", found, err)
	}
	if err := d.submit(t, open); err != nil {
		t.Fatal(err)
	}
	d.wantUnanswered(t, 0)
}

func TestAClaimThatUsedUpItsTriesCounts(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	assignment := d.claim(t)
	for range 11 {
		_ = d.database.CountSubmission(t.Context(), assignment.VerdictToken)
	}
	d.wantUnanswered(t, 1)
}

func TestAClaimThatSomethingElseEndedDoesNotCount(t *testing.T) {
	t.Parallel()

	for name, end := range map[string]func(*testing.T, desk){
		"a newer commit": func(t *testing.T, d desk) {
			t.Helper()
			d.save(t, func(snapshot *facts.Snapshot) {
				snapshot.Subject.HeadSHA = "2222222222222222222222222222222222222222"
				snapshot.Pushes[0].After = snapshot.Subject.HeadSHA
			})
		},
		"another base": func(t *testing.T, d desk) {
			t.Helper()
			d.save(t, func(snapshot *facts.Snapshot) { snapshot.Subject.BaseBranch = "next" })
		},
		"an upgrade with other release sources": func(t *testing.T, d desk) {
			t.Helper()
			if err := d.database.VoidOtherSources(t.Context(), "new"); err != nil {
				t.Fatal(err)
			}
		},
		"what the base branch has now": func(t *testing.T, d desk) {
			t.Helper()
			var id int64
			if err := d.pool.QueryRow(t.Context(), `SELECT max(id) FROM reviews`).Scan(&id); err != nil {
				t.Fatal(err)
			}
			if err := d.database.VoidReview(t.Context(), storetest.Lease(t, d.database), id); err != nil {
				t.Fatal(err)
			}
		},
		"a revoked token": func(t *testing.T, d desk) {
			t.Helper()
			if err := d.database.RevokeToken(t.Context(), d.runner); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			d := newDesk(t)
			d.claim(t)
			end(t, d)
			storetest.ExpireClaims(t, d.pool)
			d.wantUnanswered(t, 0)
		})
	}
}

func TestClaimsThatHadExpiredStayCountedWhenTheReviewIsReplaced(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	d.silent(t)
	d.silent(t)
	if err := d.database.VoidOtherSources(t.Context(), "new"); err != nil {
		t.Fatal(err)
	}
	storetest.Offer(t, d.database, storetest.Snapshot(7))
	d.silent(t)
	d.wantUnanswered(t, 3)
}

func TestOnlyClaimsOnTheSameChangeCount(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	d.silent(t)
	for _, change := range []func(*facts.Subject){
		func(subject *facts.Subject) { subject.HeadSHA = "2222222222222222222222222222222222222222" },
		func(subject *facts.Subject) { subject.BaseBranch = "next" },
		func(subject *facts.Subject) { subject.Number = 8 },
		func(subject *facts.Subject) { subject.Repository = "acme/other" },
	} {
		subject := storetest.Snapshot(7).Subject
		change(&subject)
		if found, err := d.database.Unanswered(t.Context(), subject, time.Now().Add(clocksDiffer)); err != nil || found.Claims != 0 {
			t.Errorf("%+v: %+v, %v", subject, found, err)
		}
	}
}

func TestAPastWeekIsCountedAsItWas(t *testing.T) {
	t.Parallel()

	for name, end := range map[string]func(*testing.T, desk){
		"an approval": func(t *testing.T, d desk) {
			t.Helper()
			if err := d.submit(t, d.claim(t)); err != nil {
				t.Fatal(err)
			}
		},
		"a revoked token": func(t *testing.T, d desk) {
			t.Helper()
			if err := d.database.RevokeToken(t.Context(), d.runner); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			d := newDesk(t)
			d.silent(t)
			var before time.Time
			if err := d.pool.QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			end(t, d)
			d.wantUnanswered(t, 0)
			if found := d.unansweredAt(t, before); found.Claims != 1 {
				t.Errorf("before = %+v", found)
			}
		})
	}
}

func TestAnApprovedPartStartsTheCountAgain(t *testing.T) {
	t.Parallel()

	d := newDeskWithParts(t, "1.2.5", "1.2.4")
	d.silent(t)
	d.wantUnanswered(t, 1)
	d.approve(t, d.claim(t), "read")
	d.wantUnanswered(t, 0)
	for range 3 {
		if assignment := d.silent(t); assignment.Bundle.Part != 2 {
			t.Fatalf("part %d", assignment.Bundle.Part)
		}
	}
	d.wantUnanswered(t, 3)
}

func TestCountingClaimsFailsWithoutADatabase(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	database.Close()
	if found, err := database.Unanswered(t.Context(), storetest.Snapshot(7).Subject, time.Now()); err == nil || found != (review.Unanswered{}) {
		t.Errorf("%+v, %v", found, err)
	}
}
