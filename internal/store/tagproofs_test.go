package store_test

import (
	"fmt"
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

	for name, newest := range map[string]int{"any proof": 6, "proofs for the notes of modules": 29} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			startsAgainAfter(t, newest)
		})
	}
}

// startsAgainAfter upgrades a database whose newest migration is the given
// one, with an open review.
func startsAgainAfter(t *testing.T, newest int) {
	t.Helper()
	subject := storetest.Snapshot(7).Subject
	database, pool := upgradedFrom(t, newest,
		fmt.Sprintf(`INSERT INTO pull_requests (repository, number, title, url, author_id, author_login) VALUES ('%s', %d, 'Update web', 'https://github.example/7', 4242, 'update-bot[bot]')`, subject.Repository, subject.Number),
		fmt.Sprintf(`INSERT INTO heads (pull_request_id, head_sha, base_branch, snapshot, collected_at) SELECT id, '%s', '%s', '{}', now() FROM pull_requests`, subject.HeadSHA, subject.BaseBranch),
		`INSERT INTO reviews (pull_request_id, head_sha, base_branch, pushed_at, material) SELECT pull_request_id, head_sha, base_branch, now(), '{}' FROM heads`,
	)
	var state string
	if err := pool.QueryRow(t.Context(), `SELECT state FROM reviews`).Scan(&state); err != nil || state != "void" {
		t.Errorf("the review from before is %q, %v", state, err)
	}
	if state, err := database.SetOffered(t.Context(), storetest.Lease(t, database), subject, true); err != nil || !state.Missing {
		t.Errorf("review state = %+v, %v", state, err)
	}
}
