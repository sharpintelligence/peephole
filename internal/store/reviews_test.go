package store_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

var limits = store.ClaimLimits{Lifetime: time.Hour, MaxAttempts: 3, PerRunner: 5, VerdictLifetime: time.Hour}

type desk struct {
	database *store.Store
	pool     *pgxpool.Pool
	runner   int64
}

func newDesk(t *testing.T) desk {
	t.Helper()
	database, databaseURL := storetest.OpenWithURL(t)
	storetest.Offer(t, database, storetest.Snapshot(7))
	token, _, err := database.CreateRunnerToken(t.Context(), "runner")
	if err != nil {
		t.Fatal(err)
	}
	return desk{database: database, pool: storetest.Pool(t, databaseURL), runner: token.ID}
}

func (d desk) offers(t *testing.T) []review.Offer {
	t.Helper()
	offers, err := d.database.Offers(t.Context(), limits)
	if err != nil {
		t.Fatal(err)
	}
	return offers
}

func (d desk) claim(t *testing.T) review.Assignment {
	t.Helper()
	assignment, err := d.database.Claim(t.Context(), d.runner, d.offers(t)[0].ID, limits)
	if err != nil {
		t.Fatal(err)
	}
	return assignment
}

func (d desk) submit(t *testing.T, assignment review.Assignment) error {
	t.Helper()
	report := review.Report{HeadSHA: storetest.Head, Recommendation: review.Approve, Model: "test"}
	_, err := d.database.SubmitVerdict(t.Context(), assignment.VerdictToken, assignment.ReviewID, report, store.LiveHead{HeadSHA: storetest.Head, BaseBranch: "main", Open: true}, time.Hour)
	return err
}

func (d desk) save(t *testing.T, change func(*facts.Snapshot)) {
	t.Helper()
	snapshot := storetest.Snapshot(7)
	change(&snapshot)
	if _, err := d.database.SaveSnapshot(t.Context(), storetest.Lease(t, d.database), snapshot); err != nil {
		t.Fatal(err)
	}
}

func refusedWith(err error, code review.RefusalCode) bool {
	var refusal *review.Refusal
	return errors.As(err, &refusal) && refusal.Code == code
}

func TestAMovedPullRequestVoidsReviewTokenAndVerdict(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*facts.Snapshot){
		"push":                         func(s *facts.Snapshot) { s.Subject.HeadSHA = "2222" },
		"new base":                     func(s *facts.Snapshot) { s.Subject.BaseBranch = "release" },
		"same commit restored by push": func(s *facts.Snapshot) { s.Pushes[0].At = s.Pushes[0].At.Add(time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			waiting := newDesk(t)
			waiting.save(t, change)
			if offers := waiting.offers(t); len(offers) != 0 {
				t.Errorf("still offered: %+v", offers)
			}

			claimed := newDesk(t)
			assignment := claimed.claim(t)
			claimed.save(t, change)
			if err := claimed.submit(t, assignment); !refusedWith(err, review.ReviewVoid) {
				t.Errorf("error = %v, want void", err)
			}

			reviewed := newDesk(t)
			if err := reviewed.submit(t, reviewed.claim(t)); err != nil {
				t.Fatal(err)
			}
			reviewed.save(t, change)
			reviewed.save(t, func(*facts.Snapshot) {})
			if verdict, err := reviewed.database.Verdict(t.Context(), storetest.Snapshot(7).Subject); err != nil || verdict != nil {
				t.Errorf("a verdict survived: %+v, %v", verdict, err)
			}
		})
	}
}

func TestAnUnchangedPullRequestKeepsItsReview(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*facts.Snapshot){
		"polled again":          func(*facts.Snapshot) {},
		"push history unread":   func(s *facts.Snapshot) { s.Pushes = nil },
		"title and checks move": func(s *facts.Snapshot) { s.Title = "Update web to v1.2.4 (security)" },
	} {
		d := newDesk(t)
		assignment := d.claim(t)
		d.save(t, change)
		if err := d.submit(t, assignment); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestClosingVoidsTheReview(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	assignment := d.claim(t)
	if err := d.database.CloseMissing(t.Context(), storetest.Lease(t, d.database), repository, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.submit(t, assignment); !refusedWith(err, review.ReviewVoid) {
		t.Errorf("error = %v, want void", err)
	}
}

func TestWithdrawnReviewReturns(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	lease, subject := storetest.Lease(t, d.database), storetest.Snapshot(7).Subject
	id := d.offers(t)[0].ID
	if state, err := d.database.SetOffered(t.Context(), lease, subject, false); err != nil || state.Missing || len(d.offers(t)) != 0 {
		t.Errorf("withdrawn: state = %+v, %v, offers %+v", state, err, d.offers(t))
	}
	if _, err := d.database.Claim(t.Context(), d.runner, id, limits); !refusedWith(err, review.ReviewTaken) {
		t.Errorf("a withdrawn review was claimed: %v", err)
	}
	if state, err := d.database.SetOffered(t.Context(), lease, subject, true); err != nil || state.Missing || len(d.offers(t)) != 1 {
		t.Errorf("returned: state = %+v, %v", state, err)
	}
}

func TestAnExpiredApprovalLeadsToANewReview(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	if err := d.submit(t, d.claim(t)); err != nil {
		t.Fatal(err)
	}
	if len(d.offers(t)) != 0 {
		t.Error("a finished review is still offered")
	}
	for _, statement := range []string{`ALTER TABLE verdicts DISABLE TRIGGER USER`, `UPDATE verdicts SET expires_at = clock_timestamp()`} {
		if _, err := d.pool.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	storetest.Offer(t, d.database, storetest.Snapshot(7))
	if len(d.offers(t)) != 1 {
		t.Error("the second review is not offered")
	}
	var kept int
	if err := d.pool.QueryRow(t.Context(), `SELECT count(*) FROM reviews WHERE state <> 'pending' AND material IS NOT NULL`).Scan(&kept); err != nil || kept != 0 {
		t.Errorf("%d finished reviews keep their material, %v", kept, err)
	}
}

func TestReviewsNeedTheLease(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	lost := store.Lease{Name: "repository:acme/shop", Owner: "other"}
	if _, err := d.database.SetOffered(t.Context(), lost, storetest.Snapshot(7).Subject, true); !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("error = %v", err)
	}
	if err := d.database.AddReview(t.Context(), lost, storetest.Snapshot(7), store.Prepared{}); !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("error = %v", err)
	}
}

func TestUnreadableVerdictIsAnError(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	if err := d.submit(t, d.claim(t)); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{`ALTER TABLE verdicts DISABLE TRIGGER USER`, `UPDATE verdicts SET report = '{"recommendation": "merge", "risk": 1}'`} {
		if _, err := d.pool.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	if verdict, err := d.database.Verdict(t.Context(), storetest.Snapshot(7).Subject); err == nil || verdict != nil {
		t.Errorf("verdict = %+v, %v", verdict, err)
	}
}

func TestTokens(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	first, secret, err := database.CreateRunnerToken(t.Context(), "builder")
	if err != nil || first.Kind != "runner" {
		t.Fatalf("token = %+v, %v", first, err)
	}
	if id, err := database.Runner(t.Context(), secret); err != nil || id != first.ID {
		t.Errorf("runner = %d, %v", id, err)
	}
	for _, name := range []string{"builder", "", "-x", "a b", "x\n"} {
		if _, _, err := database.CreateRunnerToken(t.Context(), name); !errors.Is(err, store.ErrTokenName) {
			t.Errorf("name %q: error = %v", name, err)
		}
	}
	if err := database.RevokeToken(t.Context(), first.ID); err != nil {
		t.Fatal(err)
	}
	if err := database.RevokeToken(t.Context(), first.ID); !errors.Is(err, store.ErrTokenUnknown) {
		t.Errorf("error = %v", err)
	}
	if _, err := database.Runner(t.Context(), secret); !refusedWith(err, review.Unauthorized) {
		t.Errorf("a revoked token still works: %v", err)
	}
	if _, _, err := database.CreateRunnerToken(t.Context(), "builder"); err != nil {
		t.Errorf("the name of a revoked token cannot be used again: %v", err)
	}
	tokens, err := database.Tokens(t.Context())
	if err != nil || len(tokens) != 2 || tokens[0].RevokedAt == nil || tokens[1].RevokedAt != nil {
		t.Errorf("tokens = %+v, %v", tokens, err)
	}
}

func TestReviewCallsFailWithoutADatabase(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	lease, assignment := storetest.Lease(t, d.database), d.claim(t)
	d.database.Close()
	_, _, created := d.database.CreateRunnerToken(t.Context(), "x")
	_, listed := d.database.Tokens(t.Context())
	_, authenticated := d.database.Runner(t.Context(), "peephole_runner_"+strings.Repeat("A", 26))
	_, offered := d.database.Offers(t.Context(), limits)
	_, verdict := d.database.Verdict(t.Context(), assignment.Subject)
	_, checked := d.database.CheckVerdictToken(t.Context(), assignment.VerdictToken, assignment.ReviewID)
	_, marked := d.database.SetOffered(t.Context(), lease, assignment.Subject, true)
	for index, err := range []error{created, listed, authenticated, offered, verdict, checked, marked, d.database.RevokeToken(t.Context(), 1), d.submit(t, assignment)} {
		var refusal *review.Refusal
		if err == nil || errors.As(err, &refusal) {
			t.Errorf("call %d: error = %v, want a failure", index, err)
		}
	}
}

func TestClaimRefusals(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	id := d.offers(t)[0].ID
	if _, err := d.database.Claim(t.Context(), d.runner, id+1, limits); !refusedWith(err, review.ReviewUnknown) {
		t.Errorf("error = %v, want unknown", err)
	}
	d.claim(t)
	if _, err := d.database.Claim(t.Context(), d.runner, id, limits); !refusedWith(err, review.ReviewTaken) {
		t.Errorf("error = %v, want taken", err)
	}
	if _, err := d.database.Claim(t.Context(), d.runner, id, store.ClaimLimits{PerRunner: 1}); !refusedWith(err, review.TooManyClaims) {
		t.Errorf("error = %v, want too many", err)
	}
	if err := d.database.RevokeToken(t.Context(), d.runner); err != nil {
		t.Fatal(err)
	}
	if _, err := d.database.Claim(t.Context(), d.runner, id, limits); !refusedWith(err, review.Unauthorized) {
		t.Errorf("error = %v, want unauthorized", err)
	}
}

func TestSubmissionsAreCheckedByTheStoreItself(t *testing.T) {
	t.Parallel()

	live := store.LiveHead{HeadSHA: storetest.Head, BaseBranch: "main", Open: true}
	for name, test := range map[string]struct {
		code    review.RefusalCode
		prepare func(*testing.T, desk, *review.Assignment, *review.Report, *store.LiveHead) error
	}{
		"forged token": {review.Unauthorized, func(_ *testing.T, _ desk, a *review.Assignment, _ *review.Report, _ *store.LiveHead) error {
			a.VerdictToken += "x"
			return nil
		}},
		"another review": {review.WrongReview, func(_ *testing.T, _ desk, a *review.Assignment, _ *review.Report, _ *store.LiveHead) error {
			a.ReviewID++
			return nil
		}},
		"another commit": {review.WrongCommit, func(_ *testing.T, _ desk, _ *review.Assignment, r *review.Report, _ *store.LiveHead) error {
			r.HeadSHA = "2222"
			return nil
		}},
		"moved head": {review.HeadMoved, func(_ *testing.T, _ desk, _ *review.Assignment, _ *review.Report, l *store.LiveHead) error {
			l.HeadSHA = "2222"
			return nil
		}},
		"revoked runner": {review.Unauthorized, func(t *testing.T, d desk, _ *review.Assignment, _ *review.Report, _ *store.LiveHead) error {
			t.Helper()
			return d.database.RevokeToken(t.Context(), d.runner)
		}},
		"expired claim": {review.TokenExpired, func(t *testing.T, d desk, _ *review.Assignment, _ *review.Report, _ *store.LiveHead) error {
			t.Helper()
			_, err := d.pool.Exec(t.Context(), `UPDATE review_claims SET expires_at = clock_timestamp()`)
			return err
		}},
		"used token": {review.TokenUsed, func(t *testing.T, d desk, a *review.Assignment, _ *review.Report, _ *store.LiveHead) error {
			t.Helper()
			return d.submit(t, *a)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			d := newDesk(t)
			assignment, report, head := d.claim(t), review.Report{HeadSHA: storetest.Head, Recommendation: review.Approve, Model: "test"}, live
			if err := test.prepare(t, d, &assignment, &report, &head); err != nil {
				t.Fatal(err)
			}
			if _, err := d.database.SubmitVerdict(t.Context(), assignment.VerdictToken, assignment.ReviewID, report, head, time.Hour); !refusedWith(err, test.code) {
				t.Errorf("error = %v, want %s", err, test.code)
			}
		})
	}
}

func TestVerdictsCannotBeRewritten(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	if err := d.deliver(t, d.claim(t), review.Hold, review.LowRisk); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`UPDATE verdicts SET holds = false, report = '{"recommendation": "merge"}'`, `DELETE FROM verdicts`, `TRUNCATE verdicts`,
		`INSERT INTO verdicts (review_id, claim_id, repository, head_sha, holds, report, expires_at) SELECT review_id, claim_id + 1, repository, head_sha, false, '{"recommendation": "merge"}', expires_at FROM verdicts`,
		`INSERT INTO reviews (pull_request_id, head_sha, base_branch, pushed_at, material) SELECT pull_request_id, head_sha, base_branch, pushed_at, '{}' FROM reviews`,
	} {
		var failure *pgconn.PgError
		if _, err := d.pool.Exec(t.Context(), statement); !errors.As(err, &failure) || failure.Code != "23001" {
			t.Errorf("%s: error = %v, want it refused", statement, err)
		}
	}
}

func TestIncompleteMaterialCannotSupportAMerge(t *testing.T) {
	t.Parallel()

	for recommendation, want := range map[review.Recommendation]bool{review.Approve: true, review.Hold: false} {
		d := newDesk(t)
		if _, err := d.pool.Exec(t.Context(), `UPDATE reviews SET material = jsonb_set(material, '{gaps}', '[{"section": "mentions", "reason": "cut"}]')`); err != nil {
			t.Fatal(err)
		}
		assignment := d.claim(t)
		if got := assignment.Bundle.IncompleteQuestions(); !slices.Equal(got, []string{"should_exist", "migrations", "breaking_changes", "companion_pins"}) {
			t.Errorf("incomplete = %v", got)
		}
		if err := d.deliver(t, assignment, recommendation, review.LowRisk); refusedWith(err, review.UnsupportedMerge) != want || !want && err != nil {
			t.Errorf("%s: error = %v", recommendation, err)
		}
	}
}

func TestTheStateOfAReviewIsKnown(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	lease, subject := storetest.Lease(t, d.database), storetest.Snapshot(7).Subject
	state := func(offered bool) store.ReviewState {
		t.Helper()
		found, err := d.database.SetOffered(t.Context(), lease, subject, offered)
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	if got := state(true); got.ReviewID != 1 || got.Search != "shown" || got.BaseSHA != "base" || got.Missing {
		t.Errorf("pending: state = %+v", got)
	}
	if err := d.submit(t, d.claim(t)); err != nil {
		t.Fatal(err)
	}
	if err := d.database.ConfirmSearch(t.Context(), lease, 1, "newer"); err != nil {
		t.Fatal(err)
	}
	if got := state(false); got.ReviewID != 1 || got.BaseSHA != "newer" || got.Missing {
		t.Errorf("approved: state = %+v", got)
	}
	if err := d.database.VoidReview(t.Context(), lease, 1); err != nil {
		t.Fatal(err)
	}
	if verdict, err := d.database.Verdict(t.Context(), subject); err != nil || verdict != nil {
		t.Errorf("verdict = %+v, %v after its review was voided", verdict, err)
	}
	if got := state(true); !got.Missing || got.ReviewID != 0 {
		t.Errorf("void: state = %+v", got)
	}
	lost := store.Lease{Name: lease.Name, Owner: "other"}
	if err := d.database.ConfirmSearch(t.Context(), lost, 1, "x"); !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("error = %v", err)
	}
	if err := d.database.VoidReview(t.Context(), lost, 1); !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("error = %v", err)
	}
}
