package review_test

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

func TestARebuildWithoutNotesIsExplainedToTheReviewer(t *testing.T) {
	t.Parallel()

	prompts := func(rebuilt ...int) map[review.Question]review.Prompt {
		bundle, err := newBundle(facts.Snapshot{}, review.Material{
			Rebuilt:  rebuilt,
			Findings: []review.Finding{{Question: review.Migrations, Text: review.RebuildExplained, Basis: "comparison"}},
			Contents: []review.Content{{Text: "image 1: 1 packages changed their version (name@old..new)", Names: []string{"deb:libc6@2.41-1..2.41-2"}, Total: 1}},
		})
		if err != nil {
			t.Fatal(err)
		}
		found := map[review.Question]review.Prompt{}
		for _, prompt := range bundle.Questions {
			found[prompt.Question] = prompt
		}
		return found
	}
	const (
		explained = "have new content under the same tag and no release notes: image 1, image 3."
		limits    = "It has not established what changed inside the packages"
		instead   = "has no notes to read"
		packages  = "deb:libc6@2.41-1..2.41-2"
	)
	for question, want := range map[review.Question][4]bool{
		review.ShouldExist:     {true, true, false, false},
		review.Migrations:      {true, true, true, true},
		review.BreakingChanges: {true, true, false, true},
		review.CompanionPins:   {false, false, false, false},
	} {
		prompt := prompts(1, 3)[question]
		for index, text := range []string{explained, limits, instead, packages} {
			if strings.Contains(prompt.Text, text) != want[index] {
				t.Errorf("%s: %q is shown: %t", question, text, !want[index])
			}
		}
		if len(prompt.Incomplete) != 0 {
			t.Errorf("%s: incomplete = %v", question, prompt.Incomplete)
		}
		outside := prompt.Text
		for strings.Contains(outside, "BEGIN UNTRUSTED") && strings.Contains(outside, packages) {
			before, rest, _ := strings.Cut(outside, "\nBEGIN UNTRUSTED")
			_, after, _ := strings.Cut(rest, "\nEND UNTRUSTED")
			outside = before + after
		}
		if strings.Contains(outside, packages) {
			t.Errorf("%s: the name of a package stands outside the fence", question)
		}
		if question == review.ShouldExist && (strings.Contains(prompt.Text, "named below") || strings.Contains(prompt.Text, "are listed")) {
			t.Error("should_exist points to a list it does not show")
		}
		if strings.Contains(prompt.Text, review.RebuildExplained) {
			t.Errorf("%s: a question that is asked says that nobody was asked", question)
		}
		ordinary := prompts()[question].Text
		if strings.Contains(ordinary, "have new content under the same tag") || strings.Contains(ordinary, instead) || question == review.Migrations && strings.Contains(ordinary, packages) {
			t.Errorf("%s speaks of a rebuild that is none", question)
		}
	}
}

func TestALongListOfPackagesIsReportedForMigrationsToo(t *testing.T) {
	t.Parallel()

	contents := []review.Content{{Text: "image 1: packages", Names: []string{strings.Repeat("x", 60<<10)}}}
	for want, material := range map[string]review.Material{
		"migrations breaking_changes": {Rebuilt: []int{1}, Contents: contents},
		"breaking_changes":            {Contents: contents},
	} {
		bundle, err := newBundle(facts.Snapshot{}, material)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(bundle.IncompleteQuestions(), " "); got != want {
			t.Errorf("incomplete = %q, want %q", got, want)
		}
	}
}
