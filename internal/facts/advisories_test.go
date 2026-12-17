package facts_test

import (
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestSeverityRank(t *testing.T) {
	t.Parallel()

	order := []facts.Severity{facts.Unrated, facts.Low, facts.Moderate, facts.High, facts.Critical}
	if !slices.IsSortedFunc(order, func(first, second facts.Severity) int { return first.Rank() - second.Rank() }) || facts.Severity("new").Rank() != facts.Unrated.Rank() {
		t.Errorf("order = %v", order)
	}
}

func TestBalance(t *testing.T) {
	t.Parallel()

	counts := func(critical, high int) facts.Counts { return facts.Counts{Critical: critical, High: high} }
	for _, test := range []struct {
		balance  facts.Balance
		worse    bool
		sentence string
	}{
		{facts.Balance{}, false, "0 critical and high before, 0 after; 0 new"},
		{facts.Balance{Before: counts(0, 15), After: counts(0, 7), New: counts(0, 3)}, false, "15 critical and high before, 7 after; 3 new, none critical"},
		{facts.Balance{Before: counts(0, 3), After: counts(0, 3), New: counts(0, 3)}, false, "3 critical and high before, 3 after; 3 new, none critical"},
		{facts.Balance{Before: counts(0, 0), After: counts(0, 3), New: counts(0, 3)}, true, "0 critical and high before, 3 after; 3 new, none critical"},
		{facts.Balance{Before: counts(2, 1), After: counts(1, 9), New: counts(0, 8)}, false, "3 critical and high before, 10 after; 8 new, none critical, critical alone: 2 before, 1 after"},
		{facts.Balance{Before: counts(1, 30), After: counts(2, 0), New: counts(1, 0)}, true, "31 critical and high before, 2 after; 1 new, all critical, critical alone: 1 before, 2 after"},
		{facts.Balance{Before: counts(2, 2), After: counts(2, 2), New: counts(1, 1), NewExploited: 1}, false, "4 critical and high before, 4 after; 2 new, 1 critical, 1 known to be exploited"},
		{facts.Balance{NewExploited: 1}, false, "0 critical and high before, 0 after; 0 new, 1 known to be exploited"},
	} {
		if got := test.balance.Sentence(); got != test.sentence || test.balance.Worse() != test.worse {
			t.Errorf("%+v: worse = %t, %q; want %t, %q", test.balance, test.balance.Worse(), got, test.worse, test.sentence)
		}
	}
}

func TestAdvisoryReportFor(t *testing.T) {
	t.Parallel()

	update := facts.Update{Datasource: facts.NPM, Package: "ui", OldVersion: "1", NewVersion: "2", OldDigest: "a", NewDigest: "b", Registry: "r"}
	report := &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{{Update: update.Key(), Scanner: "test"}}}
	if entry, found := report.For(update); !found || entry.Scanner != "test" {
		t.Errorf("entry = %+v, found %t", entry, found)
	}
	spelled := update
	spelled.Package = "UI"
	if _, found := report.For(spelled); !found {
		t.Error("another spelling of the package has no entry")
	}
	var missing *facts.AdvisoryReport
	if _, found := missing.For(update); found {
		t.Error("a missing report has an entry")
	}
	for name, change := range map[string]func(*facts.Update){
		"datasource": func(u *facts.Update) { u.Datasource = facts.PyPI }, "registry": func(u *facts.Update) { u.Registry = "" },
		"package": func(u *facts.Update) { u.Package = "x" }, "old version": func(u *facts.Update) { u.OldVersion = "0" },
		"new version": func(u *facts.Update) { u.NewVersion = "3" }, "old digest": func(u *facts.Update) { u.OldDigest = "" }, "new digest": func(u *facts.Update) { u.NewDigest = "" },
	} {
		other := update
		change(&other)
		if _, found := report.For(other); found {
			t.Errorf("another %s has the same entry", name)
		}
	}
}

func TestAdvisoryReportForSuccessor(t *testing.T) {
	t.Parallel()

	update := facts.Update{Datasource: facts.Container, Package: "web", OldVersion: "1", NewVersion: "2", OldDigest: "a", NewDigest: "b", Release: facts.Release{ServedDigest: "c"}}
	want := facts.UpdateKey{Datasource: facts.Container, Package: "web", OldVersion: "2", NewVersion: "2", OldDigest: "c", NewDigest: "b"}
	report := &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{{Update: update.Key()}}}
	if _, found := report.ForSuccessor(update); found || update.FromSuccessor().Key() != want {
		t.Errorf("found %t, key %+v", found, update.FromSuccessor().Key())
	}
	report.Successors = []facts.UpdateAdvisories{{Update: want}}
	if _, found := report.ForSuccessor(update); !found {
		t.Error("the comparison is not found")
	}
	if _, found := (*facts.AdvisoryReport)(nil).ForSuccessor(update); found {
		t.Error("a missing report has an entry")
	}
}
