package review_test

import (
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

func TestNotAskedNamesOnlyWhatCodeExplained(t *testing.T) {
	t.Parallel()

	explained := func(question review.Question, detail string, added ...string) review.Finding {
		return review.Finding{Question: question, Answer: review.Explained, Text: "text", Detail: detail, Added: added}
	}
	verdict := &review.Verdict{Findings: []review.Finding{
		explained(review.Migrations, "b"), explained(review.BreakingChanges, "b"), explained(review.Migrations, "a", "deb:x@1", "deb:y@2"),
		{Question: review.BreakingChanges, Answer: review.No, Text: "proven", Detail: "c"},
		{Question: review.BreakingChanges, Text: "asked", Detail: "d"},
	}}
	want := []string{"no reviewer was asked about migrations and breaking_changes: text (b)", "2 packages were added to the image (a): deb:x@1, deb:y@2", "no reviewer was asked about migrations: text (a)"}
	if got := verdict.NotAsked(); !slices.Equal(got, want) {
		t.Errorf("not asked = %q, want %q", got, want)
	}
	if got := (*review.Verdict)(nil).NotAsked(); got != nil {
		t.Errorf("without a verdict: %q", got)
	}
}

func TestAReviewerIsStillNeededForAnExplainedRebuild(t *testing.T) {
	t.Parallel()

	bundle, err := newBundle(facts.Snapshot{}, review.Material{Rebuilt: []int{1}, Findings: []review.Finding{
		{Question: review.Migrations, Answer: review.Explained}, {Question: review.BreakingChanges, Answer: review.Explained},
	}})
	if err != nil || !slices.Equal(bundle.Asked(), []review.Question{review.ShouldExist, review.CompanionPins}) {
		t.Errorf("asked = %v, error %v", bundle.Asked(), err)
	}
}

func TestAnExplanationEndsWithItsComparison(t *testing.T) {
	t.Parallel()

	scan := func(change func(*facts.UpdateAdvisories)) facts.UpdateAdvisories {
		made := facts.UpdateAdvisories{
			Update: facts.UpdateKey{Package: "ubuntu", NewDigest: "sha256:b"}, Changes: []facts.ImageChange{{Kind: facts.PackagesUpdated, Names: []string{"deb:libc6@1..2"}, Total: 1}},
			Rebuild: &facts.Rebuild{Rules: 1, Harmless: []facts.ImageChange{{Kind: facts.FilesDiffer, Names: []string{"/var/log/dpkg.log (text)"}, Total: 1}}},
		}
		change(&made)
		return made
	}
	same := func(*facts.UpdateAdvisories) {}
	basis := scan(same).RebuildBasis()
	verdict := func(answer review.Reply, basis string) *review.Verdict {
		return &review.Verdict{Findings: []review.Finding{
			{Question: review.Migrations, Answer: answer, Detail: "ubuntu 24.04", Basis: basis}, {Question: review.BreakingChanges, Answer: answer, Detail: "ubuntu 24.04", Basis: basis},
		}}
	}
	for name, test := range map[string]struct {
		verdict *review.Verdict
		change  func(*facts.UpdateAdvisories)
		ended   bool
	}{
		"same":                      {verdict(review.Explained, basis), same, false},
		"new vulnerability data":    {verdict(review.Explained, basis), func(scan *facts.UpdateAdvisories) { scan.Scanner, scan.Balances = "newer", []facts.Balance{{}} }, false},
		"new objection":             {verdict(review.Explained, basis), func(scan *facts.UpdateAdvisories) { scan.Rebuild.Against = scan.Rebuild.Harmless }, true},
		"other rules":               {verdict(review.Explained, basis), func(scan *facts.UpdateAdvisories) { scan.Rebuild.Rules = 2 }, true},
		"another harmless change":   {verdict(review.Explained, basis), func(scan *facts.UpdateAdvisories) { scan.Rebuild.Harmless = nil }, true},
		"another package":           {verdict(review.Explained, basis), func(scan *facts.UpdateAdvisories) { scan.Changes = nil }, true},
		"another digest":            {verdict(review.Explained, basis), func(scan *facts.UpdateAdvisories) { scan.Update.NewDigest = "sha256:c" }, true},
		"not compared any more":     {verdict(review.Explained, basis), func(scan *facts.UpdateAdvisories) { scan.Rebuild = nil }, true},
		"explained without a basis": {verdict(review.Explained, ""), func(scan *facts.UpdateAdvisories) { scan.Rebuild = nil }, true},
		"asked, with other rules":   {verdict("", basis), func(scan *facts.UpdateAdvisories) { scan.Rebuild.Rules = 2 }, true},
		"proven by a git tag":       {verdict(review.No, ""), func(scan *facts.UpdateAdvisories) { scan.Rebuild = nil }, false},
	} {
		want := []string(nil)
		if test.ended {
			want = []string{"ubuntu 24.04"}
		}
		if got := test.verdict.EndedComparisons(&facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{scan(test.change)}}); !slices.Equal(got, want) {
			t.Errorf("%s: ended = %q, want %q", name, got, want)
		}
	}
	if got := verdict(review.Explained, basis).EndedComparisons(nil); len(got) != 1 {
		t.Errorf("without a scan: %q", got)
	}
	if got := (*review.Verdict)(nil).EndedComparisons(nil); got != nil {
		t.Errorf("without a verdict: %q", got)
	}
}
