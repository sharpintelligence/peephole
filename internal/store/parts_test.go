package store_test

import (
	"testing"
	"time"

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
