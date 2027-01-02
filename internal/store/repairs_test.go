package store_test

import (
	"errors"
	"slices"
	"strconv"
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

func TestAProposedRepairOutlivesARebaseButNotANewVersion(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	want := func(head, title string, expected bool) {
		t.Helper()
		order := brokenUpdate(head)
		order.Title = title
		if wanted, err := database.WantRepair(t.Context(), order); err != nil || wanted != expected {
			t.Fatalf("%s %s: %t, %v", head, title, wanted, err)
		}
	}
	propose := func(number int, commit string) {
		t.Helper()
		if err := database.RepairProposed(t.Context(), onlyRepair(t, database).ID, number, commit, "done"); err != nil {
			t.Fatal(err)
		}
	}
	standing := func() []store.StandingRepair {
		t.Helper()
		found, err := database.StandingRepairs(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	want("one", "Update web to 2", true)
	propose(9, "first")
	want("two", "Update web to 2", false)
	want("three", "Update web to 3", true)
	if found := standing(); len(found) != 1 || found[0].Leftover != "" || found[0].PullRequest != 9 {
		t.Fatalf("standing = %+v", found)
	}
	propose(10, "second")
	found := standing()
	if len(found) != 2 || found[0].Leftover == "" || found[1].Leftover != "" {
		t.Fatalf("standing = %+v", found)
	}
	if err := database.RepairClosed(t.Context(), found[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := database.LeaveRepair(t.Context(), repository, 10, "second", "overtaken"); err != nil {
		t.Fatal(err)
	}
	if found := standing(); len(found) != 1 || found[0].Leftover != "overtaken" {
		t.Errorf("standing = %+v", found)
	}
	if _, known, err := database.RepairAt(t.Context(), repository, 10, "second"); err != nil || known {
		t.Errorf("a leftover counts: %t, %v", known, err)
	}
	want("three", "Update web to 3", true)
}

func TestAnUpdateThatCannotBeRepairedRests(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	if _, err := database.WantRepair(t.Context(), brokenUpdate("one")); err != nil {
		t.Fatal(err)
	}
	if err := database.GiveUpRepair(t.Context(), onlyRepair(t, database).ID, "impossible"); err != nil {
		t.Fatal(err)
	}
	if wanted, err := database.WantRepair(t.Context(), brokenUpdate("rebased")); err != nil || wanted {
		t.Errorf("wanted again: %t, %v", wanted, err)
	}
}

func TestAnUpdateThatKeepsMovingIsNotRepairedForever(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	made := 0
	for index := range 12 {
		wanted, err := database.WantRepair(t.Context(), brokenUpdate(strconv.Itoa(index)))
		if err != nil {
			t.Fatal(err)
		}
		if wanted {
			made++
		}
	}
	if made != 5 {
		t.Errorf("%d orders", made)
	}
}

func TestARepairThatFailsGoesBackAFewTimes(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	if _, err := database.WantRepair(t.Context(), brokenUpdate("one")); err != nil {
		t.Fatal(err)
	}
	propose := func(commit string) {
		t.Helper()
		if err := database.RepairProposed(t.Context(), onlyRepair(t, database).ID, 9, commit, "done"); err != nil {
			t.Fatal(err)
		}
	}
	again := func(commit string, want bool) {
		t.Helper()
		if wanted, err := database.RepairAgain(t.Context(), repository, 9, commit, []string{"lint failed"}); err != nil || wanted != want {
			t.Fatalf("again from %s: %t, %v", commit, wanted, err)
		}
	}
	propose("first")
	again("foreign", false)
	again("first", true)
	again("first", false)
	if found := onlyRepair(t, database); found.PullRequest != 9 || found.Order.Number != 7 || found.Order.HeadSHA != "first" || found.Order.Reasons[0] != "lint failed" {
		t.Errorf("repair = %+v", found)
	}
	if found, known, err := database.RepairAt(t.Context(), repository, 9, "first"); err != nil || !known || found.Carried != 7 {
		t.Errorf("not peephole's while it is repaired: %+v, %t, %v", found, known, err)
	}
	if wanted, err := database.WantRepair(t.Context(), brokenUpdate("rebased")); err != nil || wanted {
		t.Errorf("a second repair beside it: %t, %v", wanted, err)
	}
	propose("second")
	again("second", true)
	found := onlyRepair(t, database)
	if gaveUp, err := database.RepairFailed(t.Context(), found.ID, found.Attempts, "nothing", 3); err != nil || gaveUp {
		t.Fatalf("%t, %v", gaveUp, err)
	}
	if err := database.GiveUpRepair(t.Context(), found.ID, "impossible"); err != nil {
		t.Fatal(err)
	}
	again("second", false)
	if _, known, err := database.RepairAt(t.Context(), repository, 9, "second"); err != nil || !known {
		t.Errorf("the last repair is forgotten: %t, %v", known, err)
	}
	if standing, err := database.StandingRepairs(t.Context()); err != nil || len(standing) != 1 {
		t.Errorf("standing = %+v, %v", standing, err)
	}
}
