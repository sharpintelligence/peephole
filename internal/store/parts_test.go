package store_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

// newDeskWithParts offers a review whose release notes need one part for each version.
func newDeskWithParts(t *testing.T, versions ...string) desk {
	t.Helper()
	d := newDesk(t)
	storetest.LongNotes(t, d.pool, versions...)
	return d
}

func (d desk) as(t *testing.T, name string) desk {
	t.Helper()
	token, _, err := d.database.CreateRunnerToken(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	d.runner = token.ID
	return d
}

func (d desk) approve(t *testing.T, assignment review.Assignment, text string) store.Recorded {
	t.Helper()
	report := review.Report{
		HeadSHA: storetest.Head, Recommendation: review.Approve, Risk: review.LowRisk, Model: "test", Summary: text,
		Answers: map[review.Question]review.Answer{review.Migrations: {Reply: review.No, Claims: []review.Claim{{Text: text, Sources: []string{"deploy/web.yaml:2"}}}}},
	}
	live := store.LiveHead{HeadSHA: storetest.Head, BaseBranch: "main", Open: true}
	recorded, err := d.database.SubmitVerdict(t.Context(), assignment.VerdictToken, assignment.ReviewID, report, live, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return recorded
}

func (d desk) verdict(t *testing.T) *review.Verdict {
	t.Helper()
	verdict, err := d.database.Verdict(t.Context(), storetest.Snapshot(7).Subject)
	if err != nil {
		t.Fatal(err)
	}
	return verdict
}

func TestThereIsNoVerdictBeforeEveryPartHasOne(t *testing.T) {
	t.Parallel()

	versions := []string{"1.2.6", "1.2.5", "1.2.4"}
	d := newDeskWithParts(t, versions...)
	var first time.Time
	for index, version := range versions {
		assignment := d.claim(t)
		notes := assignment.Bundle.Material.ReleaseNotes
		if assignment.Bundle.Part != index+1 || assignment.Bundle.Parts != len(versions) || len(notes) != 1 || notes[0].Version != version {
			t.Fatalf("part %d of %d with %d notes", assignment.Bundle.Part, assignment.Bundle.Parts, len(notes))
		}
		recorded := d.approve(t, assignment, "read "+version)
		if recorded.PartsLeft != len(versions)-index-1 {
			t.Errorf("%d parts left after part %d", recorded.PartsLeft, index+1)
		}
		if index == 0 {
			first = recorded.ExpiresAt
		}
		if err := d.submit(t, assignment); !refusedWith(err, review.TokenUsed) {
			t.Errorf("a token was good for two verdicts: %v", err)
		}
		verdict := d.verdict(t)
		if recorded.PartsLeft > 0 {
			if verdict != nil || len(d.offers(t)) != 1 || d.offers(t)[0].Attempts != 0 {
				t.Errorf("after part %d: verdict %+v, offers %+v", index+1, verdict, d.offers(t))
			}
			continue
		}
		if verdict == nil || verdict.Recommendation != review.Approve || verdict.Summary != "read 1.2.6 read 1.2.5 read 1.2.4" || len(verdict.Report.Answers[review.Migrations].Claims) != len(versions) || !verdict.ExpiresAt.Equal(first) {
			t.Errorf("verdict = %+v, want it to last until %s", verdict, first)
		}
	}
	if offers := d.offers(t); len(offers) != 0 {
		t.Errorf("a finished review is still offered: %+v", offers)
	}
}

func TestAnObjectionToAnyPartHoldsTheUpdate(t *testing.T) {
	t.Parallel()

	const parts = 3
	for objectsTo := range parts {
		d := newDeskWithParts(t, "1.2.6", "1.2.5", "1.2.4")
		for range objectsTo {
			d.approve(t, d.claim(t), "fine")
		}
		if err := d.deliver(t, d.claim(t), review.Hold, review.MediumRisk); err != nil {
			t.Fatal(err)
		}
		d.wantHeld(t, storetest.Snapshot(7).Subject)
		if offers := d.offers(t); len(offers) != 0 {
			t.Errorf("part %d: offers = %+v", objectsTo+1, offers)
		}
	}
}

func TestAPartOfARevokedRunnerIsAskedAgain(t *testing.T) {
	t.Parallel()

	first := newDeskWithParts(t, "1.2.5", "1.2.4")
	first.approve(t, first.claim(t), "by the first")
	second := first.as(t, "second")
	if err := second.database.RevokeToken(t.Context(), first.runner); err != nil {
		t.Fatal(err)
	}
	for part := range 2 {
		assignment := second.claim(t)
		if assignment.Bundle.Part != part+1 {
			t.Fatalf("part %d, want %d", assignment.Bundle.Part, part+1)
		}
		second.approve(t, assignment, "by the second")
	}
	if verdict := second.verdict(t); verdict == nil || verdict.Summary != "by the second by the second" {
		t.Errorf("verdict = %+v", verdict)
	}
}

func TestAnApprovalEndsWithTheTokenOfAnyRunnerThatGaveAPart(t *testing.T) {
	t.Parallel()

	for revoked := range 2 {
		first := newDeskWithParts(t, "1.2.5", "1.2.4")
		second := first.as(t, "second")
		first.approve(t, first.claim(t), "by the first")
		second.approve(t, second.claim(t), "by the second")
		if first.verdict(t) == nil {
			t.Fatal("no verdict")
		}
		if err := first.database.RevokeToken(t.Context(), []int64{first.runner, second.runner}[revoked]); err != nil {
			t.Fatal(err)
		}
		if verdict := first.verdict(t); verdict != nil {
			t.Errorf("runner %d: the approval still counts: %+v", revoked+1, verdict)
		}
		storetest.Offer(t, first.database, storetest.Snapshot(7))
	}
}

func TestPartsOfAVoidReviewDoNotCount(t *testing.T) {
	t.Parallel()

	d := newDeskWithParts(t, "1.2.5", "1.2.4")
	d.approve(t, d.claim(t), "fine")
	if err := d.database.VoidReview(t.Context(), storetest.Lease(t, d.database), 1); err != nil {
		t.Fatal(err)
	}
	storetest.Offer(t, d.database, storetest.Snapshot(7))
	assignment := d.claim(t)
	if assignment.ReviewID == 1 || assignment.Bundle.Part != 1 {
		t.Errorf("review %d, part %d", assignment.ReviewID, assignment.Bundle.Part)
	}
}

func TestAPartCountsOnlyForTheNotesItWasAbout(t *testing.T) {
	t.Parallel()

	d := newDeskWithParts(t, "1.2.5", "1.2.4")
	d.approve(t, d.claim(t), "fine")
	if _, err := d.pool.Exec(t.Context(), `UPDATE reviews SET material = jsonb_set(material, '{release_notes,0,version}', '"1.2.9"')`); err != nil {
		t.Fatal(err)
	}
	assignment := d.claim(t)
	if assignment.Bundle.Part != 1 || d.approve(t, assignment, "new").PartsLeft != 1 {
		t.Errorf("part %d was not asked about its new notes", assignment.Bundle.Part)
	}
	d.approve(t, d.claim(t), "last")
	if verdict := d.verdict(t); verdict == nil || verdict.Summary != "new last" {
		t.Errorf("verdict = %+v", verdict)
	}
}

func TestAnUnreadablePartIsAnError(t *testing.T) {
	t.Parallel()

	d := newDeskWithParts(t, "1.2.5", "1.2.4")
	d.approve(t, d.claim(t), "fine")
	assignment := d.claim(t)
	if _, err := d.pool.Exec(t.Context(), `UPDATE review_claims SET report = '{"risk": 1}' WHERE report IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	if err := d.submit(t, assignment); err == nil || d.verdict(t) != nil {
		t.Errorf("error = %v", err)
	}
}

// submitLikeAnOldReplica records a verdict the way the version before parts of
// release notes did. Such a replica keeps running during an upgrade.
func (d desk) submitLikeAnOldReplica(t *testing.T, assignment review.Assignment, recommendation review.Recommendation) error {
	t.Helper()
	return pgx.BeginFunc(t.Context(), d.pool, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(t.Context(), `UPDATE reviews SET state = 'reviewed', offered = false, material = NULL WHERE id = $1`, assignment.ReviewID); err != nil {
			return err
		}
		_, err := transaction.Exec(t.Context(), `
			INSERT INTO verdicts (review_id, claim_id, repository, head_sha, holds, report, expires_at)
			SELECT review_id, id, 'acme/shop', head_sha, $2 <> 'merge', jsonb_build_object('recommendation', $2::text, 'risk', 'low'), clock_timestamp() + interval '1 hour'
			FROM review_claims WHERE review_id = $1 AND used_at IS NULL`, assignment.ReviewID, recommendation)
		return err
	})
}

func TestAnOldReplicaCannotApproveWithAPart(t *testing.T) {
	t.Parallel()

	versions := []string{"1.2.6", "1.2.5", "1.2.4"}
	for approved := range versions {
		for _, recommendation := range []review.Recommendation{review.Approve, review.Hold} {
			d := newDeskWithParts(t, versions...)
			for range approved {
				d.approve(t, d.claim(t), "fine")
			}
			err := d.submitLikeAnOldReplica(t, d.claim(t), recommendation)
			var failure *pgconn.PgError
			switch {
			case recommendation == review.Hold && err != nil:
				t.Errorf("after %d parts: a hold was refused: %v", approved, err)
			case recommendation == review.Approve && (!errors.As(err, &failure) || failure.Code != "23001" || d.verdict(t) != nil):
				t.Errorf("after %d parts: error = %v, verdict %+v", approved, err, d.verdict(t))
			}
		}
	}
	whole := newDesk(t)
	if err := whole.submitLikeAnOldReplica(t, whole.claim(t), review.Approve); err != nil || whole.verdict(t) == nil {
		t.Errorf("an approval of notes in one part was refused: %v", err)
	}
}

func TestTheDatabaseCountsNoPartOfARevokedRunner(t *testing.T) {
	t.Parallel()

	first := newDeskWithParts(t, "1.2.5", "1.2.4")
	first.approve(t, first.claim(t), "fine")
	last := first.as(t, "second").claim(t)
	if err := first.database.RevokeToken(t.Context(), first.runner); err != nil {
		t.Fatal(err)
	}
	_, err := first.pool.Exec(t.Context(), `
		INSERT INTO verdicts (review_id, claim_id, repository, head_sha, holds, report, token_ids, expires_at)
		SELECT review_id, id, 'acme/shop', head_sha, false, '{"recommendation": "merge", "risk": "low"}', ARRAY[$2::bigint], clock_timestamp() + interval '1 hour'
		FROM review_claims WHERE review_id = $1 AND used_at IS NULL`, last.ReviewID, first.runner)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "23001" {
		t.Errorf("error = %v", err)
	}
}

func TestAnOutdatedPartIsAskedAgainAlone(t *testing.T) {
	t.Parallel()

	for name, outdatedBeforeTheClaim := range map[string]bool{"before the last claim": true, "after the last claim": false} {
		d := newDeskWithParts(t, "1.2.6", "1.2.5", "1.2.4")
		for range 2 {
			d.approve(t, d.claim(t), "early")
		}
		expire := func() {
			if _, err := d.pool.Exec(t.Context(), `UPDATE review_claims SET used_at = used_at - interval '1 hour' WHERE id = (SELECT min(id) FROM review_claims)`); err != nil {
				t.Fatal(err)
			}
		}
		var parts []int
		if outdatedBeforeTheClaim {
			expire()
		}
		for range 2 {
			assignment := d.claim(t)
			if len(parts) == 0 && !outdatedBeforeTheClaim {
				expire()
			}
			parts = append(parts, assignment.Bundle.Part)
			d.approve(t, assignment, "late")
		}
		want := []int{3, 1}
		if outdatedBeforeTheClaim {
			want = []int{1, 3}
		}
		verdict := d.verdict(t)
		if !slices.Equal(parts, want) || verdict == nil || verdict.Summary != "early late late" || !verdict.ExpiresAt.After(time.Now()) {
			t.Errorf("%s: parts %v, verdict %+v", name, parts, verdict)
		}
	}
}
