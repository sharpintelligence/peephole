package facts_test

import (
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestSeverityRank(t *testing.T) {
	t.Parallel()

	order := []facts.Severity{facts.Low, facts.Moderate, facts.High, facts.Critical, facts.Unrated}
	if !slices.IsSortedFunc(order, func(first, second facts.Severity) int { return first.Rank() - second.Rank() }) {
		t.Errorf("order = %v", order)
	}
	if facts.Unrated.Rated() || facts.Severity("").Rated() || !facts.Low.Rated() || facts.Severity("").Rank() != facts.Unrated.Rank() {
		t.Error("a severity nobody gave counts as rated")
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
