package store_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func (d desk) deliver(t *testing.T, assignment review.Assignment, recommendation review.Recommendation, risk review.Risk) error {
	t.Helper()
	report := review.Report{HeadSHA: assignment.Subject.HeadSHA, Recommendation: recommendation, Risk: risk, Model: "test"}
	live := store.LiveHead{HeadSHA: assignment.Subject.HeadSHA, BaseBranch: assignment.Subject.BaseBranch, Open: true}
	_, err := d.database.SubmitVerdict(t.Context(), assignment.VerdictToken, assignment.ReviewID, report, live, time.Hour)
	return err
}

func (d desk) wantHeld(t *testing.T, subject facts.Subject) {
	t.Helper()
	verdict, err := d.database.Verdict(t.Context(), subject)
	if err != nil || verdict == nil || verdict.Subject != subject || verdict.Recommendation != review.Hold && verdict.Risk != review.HighRisk {
		t.Errorf("verdict = %+v, %v, want the hold", verdict, err)
	}
}

func TestAHoldDeliveredDuringAPollOpensNoSecondReview(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	lease, snapshot := storetest.Lease(t, d.database), storetest.Snapshot(7)
	if err := d.deliver(t, d.claim(t), review.Hold, review.LowRisk); err != nil {
		t.Fatal(err)
	}
	state, err := d.database.SetOffered(t.Context(), lease, snapshot.Subject, true)
	if err != nil || state.Missing {
		t.Errorf("state = %+v, %v; the poll decided before the hold arrived", state, err)
	}
	if err := d.database.AddReview(t.Context(), lease, snapshot, store.Prepared{}); err != nil {
		t.Errorf("error = %v", err)
	}
	if offers := d.offers(t); len(offers) != 0 {
		t.Errorf("a held commit is offered again: %+v", offers)
	}
	d.wantHeld(t, snapshot.Subject)
}

func TestAHoldIsFinalForItsCommit(t *testing.T) {
	t.Parallel()

	for name, after := range map[string]func(*testing.T, desk){
		"expired": func(t *testing.T, d desk) {
			t.Helper()
			if _, err := d.pool.Exec(t.Context(), `ALTER TABLE verdicts DISABLE TRIGGER USER`); err != nil {
				t.Fatal(err)
			}
			if _, err := d.pool.Exec(t.Context(), `UPDATE verdicts SET expires_at = clock_timestamp() - interval '1 day'`); err != nil {
				t.Fatal(err)
			}
		},
		"runner revoked": func(t *testing.T, d desk) {
			t.Helper()
			if err := d.database.RevokeToken(t.Context(), d.runner); err != nil {
				t.Fatal(err)
			}
		},
		"other commit and back": func(t *testing.T, d desk) {
			t.Helper()
			d.save(t, func(s *facts.Snapshot) { s.Subject.HeadSHA = "2222" })
			d.save(t, func(s *facts.Snapshot) { s.Pushes[0].At = s.Pushes[0].At.Add(time.Hour) })
		},
		"other base and back": func(t *testing.T, d desk) {
			t.Helper()
			d.save(t, func(s *facts.Snapshot) { s.Subject.BaseBranch = "release" })
			d.save(t, func(*facts.Snapshot) {})
		},
		"closed and reopened": func(t *testing.T, d desk) {
			t.Helper()
			if err := d.database.CloseMissing(t.Context(), storetest.Lease(t, d.database), repository, nil); err != nil {
				t.Fatal(err)
			}
			d.save(t, func(*facts.Snapshot) {})
		},
	} {
		for _, kind := range []struct {
			recommendation review.Recommendation
			risk           review.Risk
		}{{review.Hold, review.LowRisk}, {review.Approve, review.HighRisk}} {
			t.Run(fmt.Sprintf("%s/%s %s", name, kind.recommendation, kind.risk), func(t *testing.T) {
				t.Parallel()

				d := newDesk(t)
				if err := d.deliver(t, d.claim(t), kind.recommendation, kind.risk); err != nil {
					t.Fatal(err)
				}
				after(t, d)
				subject := storetest.Snapshot(7).Subject
				d.wantHeld(t, subject)
				if state, err := d.database.SetOffered(t.Context(), storetest.Lease(t, d.database), subject, true); err != nil || state.Missing {
					t.Errorf("state = %+v, %v", state, err)
				}
			})
		}
	}
}

func TestANewCommitStartsAgainAfterAHold(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	if err := d.deliver(t, d.claim(t), review.Hold, review.LowRisk); err != nil {
		t.Fatal(err)
	}
	next := storetest.Snapshot(7)
	next.Subject.HeadSHA = "2222222222222222222222222222222222222222"
	storetest.Offer(t, d.database, next)
	if err := d.deliver(t, d.claim(t), review.Approve, review.LowRisk); err != nil {
		t.Fatal(err)
	}
	if verdict, err := d.database.Verdict(t.Context(), next.Subject); err != nil || verdict == nil || verdict.Recommendation != review.Approve {
		t.Errorf("verdict = %+v, %v", verdict, err)
	}
	d.wantHeld(t, storetest.Snapshot(7).Subject)
}

// The unique index makes two open reviews of one change impossible, so this
// test removes it to show that a hold wins even then.
func TestConcurrentVerdictsNeverTurnAHoldIntoAMerge(t *testing.T) {
	t.Parallel()

	for range 8 {
		d := newDesk(t)
		for _, statement := range []string{
			`DROP INDEX reviews_one_pending`,
			`INSERT INTO reviews (pull_request_id, head_sha, base_branch, pushed_at, material) SELECT pull_request_id, head_sha, base_branch, pushed_at, material FROM reviews, generate_series(1, 3)`,
		} {
			if _, err := d.pool.Exec(t.Context(), statement); err != nil {
				t.Fatal(err)
			}
		}
		var assignments []review.Assignment
		for range 4 {
			assignments = append(assignments, d.claim(t))
		}
		var group sync.WaitGroup
		for index, assignment := range assignments {
			recommendation := review.Approve
			if index == 2 {
				recommendation = review.Hold
			}
			group.Go(func() {
				err := d.deliver(t, assignment, recommendation, review.LowRisk)
				var refusal *review.Refusal
				if err != nil && !errors.As(err, &refusal) || err != nil && recommendation == review.Hold {
					t.Errorf("%s: %v", recommendation, err)
				}
			})
		}
		group.Wait()
		d.wantHeld(t, storetest.Snapshot(7).Subject)
	}
}

func TestRevokingARunnerFreesItsReviews(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	for range limits.MaxAttempts {
		d.claim(t)
		if _, err := d.pool.Exec(t.Context(), `UPDATE review_claims SET expires_at = clock_timestamp() WHERE id < (SELECT max(id) FROM review_claims) + $1`, 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.database.RevokeToken(t.Context(), d.runner); err != nil {
		t.Fatal(err)
	}
	if offers := d.offers(t); len(offers) != 1 || offers[0].Attempts != 0 {
		t.Errorf("offers = %+v, want the attempts of the revoked runner given back", offers)
	}

	held := newDesk(t)
	held.claim(t)
	if err := held.database.RevokeToken(t.Context(), held.runner); err != nil {
		t.Fatal(err)
	}
	if offers := held.offers(t); len(offers) != 1 || offers[0].Attempts != 0 {
		t.Errorf("offers = %+v, want the claimed review back", offers)
	}
}

func TestAnotherListOfSourcesVoidsReviewsButNoHold(t *testing.T) {
	t.Parallel()

	for recommendation, kept := range map[review.Recommendation]bool{review.Approve: false, review.Hold: true} {
		d := newDesk(t)
		if err := d.deliver(t, d.claim(t), recommendation, review.LowRisk); err != nil {
			t.Fatal(err)
		}
		subject := storetest.Snapshot(7).Subject
		if err := d.database.VoidOtherSources(t.Context(), storetest.Sources); err != nil {
			t.Fatal(err)
		}
		if verdict, err := d.database.Verdict(t.Context(), subject); err != nil || verdict == nil {
			t.Errorf("%s: verdict = %+v, %v with the same sources", recommendation, verdict, err)
		}
		if err := d.database.VoidOtherSources(t.Context(), "changed"); err != nil {
			t.Fatal(err)
		}
		if verdict, err := d.database.Verdict(t.Context(), subject); err != nil || (verdict != nil) != kept {
			t.Errorf("%s: verdict = %+v, %v with other sources", recommendation, verdict, err)
		}
	}
	d := newDesk(t)
	assignment := d.claim(t)
	if err := d.database.VoidOtherSources(t.Context(), "changed"); err != nil {
		t.Fatal(err)
	}
	if err := d.submit(t, assignment); !refusedWith(err, review.ReviewVoid) {
		t.Errorf("error = %v, want void", err)
	}
}

func TestObstaclesAreRememberedForAWhile(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	lease, snapshot := storetest.Lease(t, database), storetest.Snapshot(7)
	if _, err := database.SaveSnapshot(t.Context(), lease, snapshot); err != nil {
		t.Fatal(err)
	}
	if err := database.AddObstacles(t.Context(), lease, snapshot, []review.Obstacle{{Kind: review.IncompleteMaterial, Detail: "no notes\x00"}}, storetest.Sources); err != nil {
		t.Fatal(err)
	}
	state, err := database.SetOffered(t.Context(), lease, snapshot.Subject, true)
	if err != nil || state.Missing || len(state.Obstacles) != 1 {
		t.Errorf("state = %+v, %v", state, err)
	}
	if offers, err := database.Offers(t.Context(), limits); err != nil || len(offers) != 0 {
		t.Errorf("offers = %+v, %v", offers, err)
	}
	if _, err := storetest.Pool(t, databaseURL).Exec(t.Context(), `UPDATE reviews SET created_at = created_at - interval '7 hours'`); err != nil {
		t.Fatal(err)
	}
	if state, err := database.SetOffered(t.Context(), lease, snapshot.Subject, true); err != nil || !state.Missing {
		t.Errorf("state = %+v, %v, want a new look after some hours", state, err)
	}
	database.Close()
	if err := database.VoidOtherSources(t.Context(), "x"); err == nil {
		t.Error("no error without a database")
	}
}

func TestAHoldIsStoredWhileThePullRequestLooksMoved(t *testing.T) {
	t.Parallel()

	other := store.LiveHead{HeadSHA: storetest.Head, BaseBranch: "release", Open: true}
	hold := review.Report{HeadSHA: storetest.Head, Recommendation: review.Hold, Model: "test"}
	for name, prepare := range map[string]func(*testing.T, desk){
		"base differs at GitHub": func(t *testing.T, _ desk) { t.Helper() },
		"review already void": func(t *testing.T, d desk) {
			t.Helper()
			d.save(t, func(s *facts.Snapshot) { s.Subject.BaseBranch = "release" })
		},
		"closed": func(t *testing.T, d desk) {
			t.Helper()
			if err := d.database.CloseMissing(t.Context(), storetest.Lease(t, d.database), repository, nil); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			d := newDesk(t)
			assignment := d.claim(t)
			prepare(t, d)
			if _, err := d.database.SubmitVerdict(t.Context(), assignment.VerdictToken, assignment.ReviewID, hold, other, time.Hour); err != nil {
				t.Fatalf("the hold was refused: %v", err)
			}
			d.save(t, func(*facts.Snapshot) {})
			d.wantHeld(t, storetest.Snapshot(7).Subject)
		})
	}
}

func TestAHoldCountsForTheCommitInEveryPullRequest(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	storetest.Offer(t, d.database, storetest.Snapshot(8))
	first, second := d.claim(t), d.claim(t)
	if err := d.deliver(t, first, review.Hold, review.LowRisk); err != nil {
		t.Fatal(err)
	}
	if err := d.deliver(t, second, review.Approve, review.LowRisk); !refusedWith(err, review.CommitHeld) {
		t.Errorf("error = %v, want held", err)
	}
	d.wantHeld(t, second.Subject)
	elsewhere := second.Subject
	elsewhere.Repository = "acme/other"
	if verdict, err := d.database.Verdict(t.Context(), elsewhere); err != nil || verdict != nil {
		t.Errorf("verdict in another repository = %+v, %v", verdict, err)
	}
}
