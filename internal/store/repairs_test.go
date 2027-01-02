package store_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/repair"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func brokenUpdate(head string) repair.Order {
	return repair.Order{Repository: repository, Number: 7, Title: "Update web", HeadSHA: head, BaseBranch: "main", Reasons: []string{"pytest failed"}}
}

func onlyRepair(t *testing.T, database *store.Store) store.Repair {
	t.Helper()
	wanted, err := database.WantedRepairs(t.Context())
	if err != nil || len(wanted) != 1 {
		t.Fatalf("wanted = %+v, %v", wanted, err)
	}
	return wanted[0]
}

func TestACommitIsRepairedOnce(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	for _, test := range []struct {
		head string
		want bool
	}{{"one", true}, {"one", false}, {"two", true}, {"one", false}} {
		if wanted, err := database.WantRepair(t.Context(), brokenUpdate(test.head)); err != nil || wanted != test.want {
			t.Fatalf("%s: %t, %v", test.head, wanted, err)
		}
	}
	found := onlyRepair(t, database)
	if order := found.Order; order.HeadSHA != "two" || order.BaseBranch != "main" || order.Title != "Update web" || !slices.Equal(order.Reasons, []string{"pytest failed"}) {
		t.Errorf("order = %+v", order)
	}
	if err := database.OutdateRepair(t.Context(), found.ID, "closed"); err != nil {
		t.Fatal(err)
	}
	if wanted, err := database.WantRepair(t.Context(), brokenUpdate("two")); err != nil || wanted {
		t.Errorf("wanted again: %t, %v", wanted, err)
	}
}

func TestARepairIsGivenUpAfterSomeFailures(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	if _, err := database.WantRepair(t.Context(), brokenUpdate("one")); err != nil {
		t.Fatal(err)
	}
	found := onlyRepair(t, database)
	if gaveUp, err := database.RepairFailed(t.Context(), found.ID, 0, "no result", 2); err != nil || gaveUp {
		t.Fatalf("%t, %v", gaveUp, err)
	}
	if _, err := database.RepairFailed(t.Context(), found.ID, 0, "the same again", 2); !errors.Is(err, store.ErrRepairEnded) {
		t.Errorf("the same attempt counted twice: %v", err)
	}
	if again := onlyRepair(t, database); again.Attempts != 1 {
		t.Errorf("attempts = %d", again.Attempts)
	}
	if gaveUp, err := database.RepairFailed(t.Context(), found.ID, 1, "no result", 2); err != nil || !gaveUp {
		t.Fatalf("%t, %v", gaveUp, err)
	}
	if err := database.RepairProposed(t.Context(), found.ID, 9, "made", "done"); !errors.Is(err, store.ErrRepairEnded) {
		t.Errorf("err = %v", err)
	}
}

func TestOnlyACommitThatPeepholeMadeIsARepair(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	if _, err := database.WantRepair(t.Context(), brokenUpdate("one")); err != nil {
		t.Fatal(err)
	}
	if err := database.RepairProposed(t.Context(), onlyRepair(t, database).ID, 9, "made", "done"); err != nil {
		t.Fatal(err)
	}
	found, known, err := database.RepairAt(t.Context(), repository, 9, "made")
	if want := (store.ProposedRepair{PullRequest: 9, CommitSHA: "made", Carried: 7, CarriedSHA: "one"}); err != nil || !known || found != want {
		t.Errorf("%+v, %t, %v", found, known, err)
	}
	for name, test := range map[string]struct {
		repository, commit string
		number             int
	}{"another commit": {repository, "pushed", 9}, "another pull request": {repository, "made", 10}, "another repository": {"acme/other", "made", 9}, "the bot's": {repository, "one", 7}} {
		if _, known, err := database.RepairAt(t.Context(), test.repository, test.number, test.commit); err != nil || known {
			t.Errorf("%s: %t, %v", name, known, err)
		}
	}
}
