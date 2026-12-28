package review_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const linesOfAFile = `has the lines that this file of the project gained between the two tags`

func gainedLines() review.ReleaseNote {
	return review.ReleaseNote{Package: "example.org/lib", From: "v1.2.3", Version: "v1.2.5", File: "docs/NEWS.md", URL: "https://github.com/acme/lib/blob/v1.2.5/docs/NEWS.md", Text: "1.2.5\nnew\n"}
}

// TestAReviewerIsToldWhatTheLinesOfAChangelogAre looks for the sentence outside
// the fence, and only where such lines are shown.
func TestAReviewerIsToldWhatTheLinesOfAChangelogAre(t *testing.T) {
	t.Parallel()

	const shown = "example.org/lib v1.2.3 to v1.2.5, lines added to docs/NEWS.md\nsource: https://github.com/acme/lib/blob/v1.2.5/docs/NEWS.md\n1.2.5\nnew\n"
	large := gainedLines()
	large.Text += strings.Repeat("- a point\n", 3<<10)
	for name, test := range map[string]struct {
		notes []review.ReleaseNote
		told  []bool
	}{
		"a release":           {releases(100), []bool{false}},
		"lines of a file":     {[]review.ReleaseNote{gainedLines()}, []bool{true}},
		"both in one part":    {append(releases(100), gainedLines()), []bool{true}},
		"in the second alone": {append(releases(40<<10), large), []bool{false, true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			bundles, err := newParts(test.notes)
			if err != nil || len(bundles) != len(test.told) || len(review.Obstacles(bundles)) != 0 {
				t.Fatalf("%d parts, %v, obstacles %v", len(bundles), err, review.Obstacles(bundles))
			}
			for index, bundle := range bundles {
				for _, prompt := range bundle.Questions {
					before, _, _ := strings.Cut(prompt.Text, "Release notes, each with its source:")
					_, notes, asked := strings.Cut(prompt.Text, "Release notes, each with its source:")
					said, fenced, _ := strings.Cut(notes, "\nBEGIN UNTRUSTED ")
					told := asked && test.told[index]
					if strings.Contains(said, linesOfAFile) != told || strings.Contains(before, linesOfAFile) || strings.Contains(fenced, linesOfAFile) || strings.Contains(fenced, shown) != told {
						t.Errorf("part %d, %s: told %t, want %t", bundle.Part, prompt.Question, !told, told)
					}
				}
			}
		})
	}
}

func newParts(notes []review.ReleaseNote) ([]review.Bundle, error) {
	return review.NewBundles(facts.Snapshot{}, review.Material{ReleaseNotes: notes})
}

// TestANoteOfAReleaseIsStoredAsBefore keeps reviews of an earlier build readable
// and their parts the same.
func TestANoteOfAReleaseIsStoredAsBefore(t *testing.T) {
	t.Parallel()

	encoded, err := json.Marshal(review.ReleaseNote{Package: "web", Version: "1.2.4", URL: "https://example.com/1", Text: "x"})
	if want := `{"package":"web","version":"1.2.4","url":"https://example.com/1","text":"x"}`; err != nil || string(encoded) != want {
		t.Errorf("note = %s, %v, want %s", encoded, err, want)
	}
	if !review.ValidSource(gainedLines().URL) {
		t.Error("a claim cannot name the file as its source")
	}
}
