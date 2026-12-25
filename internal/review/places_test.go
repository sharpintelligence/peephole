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

func TestALineThatOnlyNamesAModuleIsNoProof(t *testing.T) {
	t.Parallel()

	shown := []review.Mention{
		{Path: "go.mod", Line: 7, Text: "\tgithub.com/acme/lib v1.2.5"},
		{Path: "go.sum", Line: 3, Text: "github.com/acme/lib v1.2.5 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="},
		{Path: "main.go", Line: 4, Text: "import ("},
		{Path: "main.go", Line: 5, Text: "\t\"github.com/acme/lib\""},
		{Path: "main.go", Line: 6, Text: "\t_ \"github.com/acme/lib/sqlite\""},
		{Path: "main.go", Line: 12, Text: "\tstore := lib.Open(\"sqlite\")"},
		{Path: "k.yaml", Line: 1, Text: "image: postgres:18"},
	}
	tests := map[string]bool{
		"go.mod:7": false, "go.mod:1-10": false, "go.sum:3": false, "main.go:4": false, "main.go:5": false, "main.go:4-6": false, "k.yaml:1": false,
		"main.go:12": true, "main.go:5-12": true,
	}
	for source, accepted := range tests {
		report := review.Report{Recommendation: review.Approve, Answers: map[review.Question]review.Answer{
			review.Migrations: {Reply: review.NotHere, Claims: []review.Claim{{Text: "x", Sources: []string{source}}}},
		}}
		if err := report.CheckPlaces(shown); (err == nil) != accepted {
			t.Errorf("%s: %v", source, err)
		}
	}
}
