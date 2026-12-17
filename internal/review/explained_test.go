package review_test

import (
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

func TestNotAskedNamesOnlyWhatCodeExplained(t *testing.T) {
	t.Parallel()

	explained := func(question review.Question, detail string) review.Finding {
		return review.Finding{Question: question, Answer: review.Explained, Text: "text", Detail: detail}
	}
	verdict := &review.Verdict{Findings: []review.Finding{
		explained(review.Migrations, "b"), explained(review.BreakingChanges, "b"), explained(review.Migrations, "a"),
		{Question: review.BreakingChanges, Answer: review.No, Text: "proven", Detail: "c"},
		{Question: review.BreakingChanges, Text: "asked", Detail: "d"},
	}}
	want := []string{"no reviewer was asked about migrations and breaking_changes: text (b)", "no reviewer was asked about migrations: text (a)"}
	if got := verdict.NotAsked(); !slices.Equal(got, want) {
		t.Errorf("not asked = %q, want %q", got, want)
	}
	if got := (*review.Verdict)(nil).NotAsked(); got != nil {
		t.Errorf("without a verdict: %q", got)
	}
}

func TestAReviewerIsStillNeededForAnExplainedRebuild(t *testing.T) {
	t.Parallel()

	bundle, err := review.NewBundle(facts.Snapshot{}, review.Material{Rebuilt: []int{1}, Findings: []review.Finding{
		{Question: review.Migrations, Answer: review.Explained}, {Question: review.BreakingChanges, Answer: review.Explained},
	}})
	if err != nil || !slices.Equal(bundle.Asked(), []review.Question{review.ShouldExist, review.CompanionPins}) {
		t.Errorf("asked = %v, error %v", bundle.Asked(), err)
	}
}
