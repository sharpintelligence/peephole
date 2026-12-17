package facts_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestRollbackReportOnlyGetsWorse(t *testing.T) {
	t.Parallel()

	var missing *facts.RollbackReport
	if missing.CanRollBack() || (&facts.RollbackReport{}).CanRollBack() {
		t.Error("a missing or empty report counts as reversible")
	}
	report := facts.NewRollbackReport()
	if !report.CanRollBack() {
		t.Errorf("report = %+v", report)
	}
	for _, step := range []struct {
		code facts.RollbackCode
		want facts.Reversibility
	}{
		{facts.RenderFailed, facts.Undetermined},
		{facts.RaisedByReviewer, facts.NotReversible},
		{facts.RenderTimedOut, facts.NotReversible},
		{"a-code-from-the-future", facts.NotReversible},
	} {
		report.Raise(facts.RollbackReason{Code: step.code})
		report.Raise(facts.RollbackReason{Code: step.code})
		if report.Result != step.want || report.CanRollBack() {
			t.Errorf("after %s: %s, want %s", step.code, report.Result, step.want)
		}
	}
	if len(report.Reasons) != 4 {
		t.Errorf("reasons = %+v, want each once", report.Reasons)
	}
	if future := facts.NewRollbackReport(facts.RollbackReason{Code: "new"}); future.Result != facts.Undetermined {
		t.Errorf("an unfamiliar code gives %s", future.Result)
	}
	clone := report.Clone()
	clone.Raise(facts.RollbackReason{Code: facts.CRDAdded})
	if len(report.Reasons) != 4 {
		t.Error("raising a clone changed the original")
	}
}
