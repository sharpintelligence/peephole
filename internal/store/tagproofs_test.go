package store_test

import (
	"testing"
	"time"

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

func TestReviewsFromBeforeTagsWereRememberedStartAgain(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	storetest.Offer(t, database, storetest.Snapshot(7))
	for _, statement := range []string{`DROP TABLE git_tag_proofs`, `DELETE FROM schema_migrations WHERE name LIKE '%git_tag_proofs%'`} {
		if _, err := pool.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	if applied, err := database.Migrate(t.Context()); err != nil || len(applied) != 1 {
		t.Fatalf("applied %v, %v", applied, err)
	}
	if state, err := database.SetOffered(t.Context(), storetest.Lease(t, database), storetest.Snapshot(7).Subject, true); err != nil || !state.Missing {
		t.Errorf("review state = %+v, %v", state, err)
	}
}
