package store_test

import (
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func TestTheFirstUseOfAGitTagIsRemembered(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	for _, proof := range []store.TagProof{
		{Repository: "Acme/Web", Tag: "v1.2.3", Object: "first"},
		{Repository: "acme/web", Tag: "v1.2.3", Object: "second"},
		{Repository: "acme/web", Tag: "V1.2.3", Object: "third"},
		{Repository: "acme/api", Tag: "v1.2.3", Object: "fourth"},
	} {
		if err := database.RememberTag(t.Context(), proof); err != nil {
			t.Fatal(err)
		}
	}
	found, err := database.RememberedTags(t.Context(), "acme/WEB")
	if err != nil || len(found) != 2 {
		t.Fatalf("remembered %v, %v", found, err)
	}
	objects := map[string]string{}
	for _, proof := range found {
		objects[proof.Tag] = proof.Object
		if time.Since(proof.FirstUsedAt).Abs() > time.Hour {
			t.Errorf("first used at %v", proof.FirstUsedAt)
		}
	}
	if objects["v1.2.3"] != "first" || objects["V1.2.3"] != "third" {
		t.Errorf("objects = %v", objects)
	}
	if err := database.RememberTag(t.Context(), store.TagProof{Repository: "acme/web", Tag: "v1.2.4"}); err == nil {
		t.Error("a tag that points to nothing was remembered")
	}
	database.Close()
	if _, err := database.RememberedTags(t.Context(), "acme/web"); err == nil {
		t.Error("no error from a closed database")
	}
}

// An older version that still runs during an upgrade opens reviews without
// recording the tags they rest on.
func TestAReviewWithoutRememberedTagsStartsAgain(t *testing.T) {
	t.Parallel()

	for name, approve := range map[string]bool{"waiting": false, "approved": true} {
		d := newDesk(t)
		assignment := d.claim(t)
		if approve {
			if err := d.submit(t, assignment); err != nil {
				t.Fatal(err)
			}
		}
		d.save(t, func(*facts.Snapshot) {})
		if verdict, err := d.database.Verdict(t.Context(), storetest.Snapshot(7).Subject); err != nil || (verdict != nil) != approve {
			t.Fatalf("%s: the verdict of a review with remembered tags: %+v, %v", name, verdict, err)
		}
		if _, err := d.pool.Exec(t.Context(), `UPDATE reviews SET tags_remembered = DEFAULT`); err != nil {
			t.Fatal(err)
		}
		d.save(t, func(*facts.Snapshot) {})
		if verdict, err := d.database.Verdict(t.Context(), storetest.Snapshot(7).Subject); err != nil || verdict != nil {
			t.Errorf("%s: verdict = %+v, %v", name, verdict, err)
		}
		if err := d.submit(t, assignment); err == nil {
			t.Errorf("%s: the claim still counts", name)
		}
		if state, err := d.database.SetOffered(t.Context(), storetest.Lease(t, d.database), storetest.Snapshot(7).Subject, true); err != nil || !state.Missing {
			t.Errorf("%s: review state = %+v, %v", name, state, err)
		}
	}
}

func TestAHoldStaysWithoutRememberedTags(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	if err := d.deliver(t, d.claim(t), review.Hold, review.LowRisk); err != nil {
		t.Fatal(err)
	}
	if _, err := d.pool.Exec(t.Context(), `UPDATE reviews SET tags_remembered = DEFAULT`); err != nil {
		t.Fatal(err)
	}
	d.save(t, func(*facts.Snapshot) {})
	if verdict, err := d.database.Verdict(t.Context(), storetest.Snapshot(7).Subject); err != nil || verdict == nil || verdict.Recommendation != review.Hold {
		t.Errorf("verdict = %+v, %v", verdict, err)
	}
}

func TestReviewsFromBeforeTagsWereRememberedStartAgain(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	storetest.Offer(t, database, storetest.Snapshot(7))
	for _, statement := range []string{
		`DROP TABLE git_tag_proofs, tag_listings, newer_tags, merge_answers, merge_requests`,
		`DROP FUNCTION refuse_merge_log_change, check_merge_request`,
		`ALTER TABLE reviews DROP COLUMN tags_remembered`,
		`ALTER TABLE review_claims DROP COLUMN part, DROP COLUMN parts, DROP COLUMN report`,
		`ALTER TABLE verdicts DROP COLUMN token_ids`,
		`DELETE FROM schema_migrations WHERE name LIKE '%git_tag_proofs%' OR name LIKE '%tags_remembered%' OR name LIKE '%newer_tags%' OR name LIKE '%review_parts%' OR name LIKE '%merge_requests%'`,
	} {
		if _, err := pool.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	if applied, err := database.Migrate(t.Context()); err != nil || len(applied) != 5 {
		t.Fatalf("applied %v, %v", applied, err)
	}
	if state, err := database.SetOffered(t.Context(), storetest.Lease(t, database), storetest.Snapshot(7).Subject, true); err != nil || !state.Missing {
		t.Errorf("review state = %+v, %v", state, err)
	}
}
