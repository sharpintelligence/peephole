package review_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/review"
)

func TestTheNameOfAStepOrAHeadingIsNoProof(t *testing.T) {
	t.Parallel()

	const workflow = ".github/workflows/ci.yml"
	const document = "docs/store.md"
	shown := []review.Mention{{Path: workflow, Line: 1, Text: "- name: Setup"}, {Path: workflow, Line: 2, Text: "with:"}, {Path: workflow, Line: 3, Text: "store: postgres"}, {Path: document, Line: 1, Text: "# The store is postgres", Heading: true}, {Path: document, Line: 2, Text: "The store is postgres."}}
	for source, accepted := range map[string]bool{workflow + ":1": false, workflow + ":1-2": false, workflow + ":3": true, document + ":1": false, document + ":2": true, document + ":1-2": true} {
		report := review.Report{Recommendation: review.Approve, Answers: map[review.Question]review.Answer{
			review.Migrations: {Reply: review.NotHere, Claims: []review.Claim{{Text: "x", Sources: []string{source}}}},
		}}
		if err := report.CheckPlaces(shown); (err == nil) != accepted {
			t.Errorf("%s: %v", source, err)
		}
	}
}
