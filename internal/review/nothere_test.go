package review_test

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const noteAddress = "https://github.com/acme/web/releases/tag/1.2.4"

func usesPostgres(t *testing.T) review.Bundle {
	t.Helper()
	bundle, err := review.NewBundle(facts.Snapshot{Subject: facts.Subject{HeadSHA: head}}, review.Material{
		ReleaseNotes: []review.ReleaseNote{{Package: "web", Version: "1.2.4", URL: noteAddress, Text: "The SQLite file is converted."}},
		Mentions: []review.Mention{
			{Path: "deploy/web.yaml", Line: 20, Text: "- {name: STORE, value: postgres} # no SQLite here"},
			{Path: "deploy/web.yaml", Line: 30, Text: "  - image: ghcr.io/acme/web:1.2.4"},
			{Path: "deploy/web.yaml", Line: 31, Text: ""},
			{Path: "deploy/web.yaml", Line: 32, Text: "    args: [--store, postgres]"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func TestAMigrationThatDoesNotApplyNeedsALineOfTheRepository(t *testing.T) {
	t.Parallel()

	bundle := usesPostgres(t)
	for name, test := range map[string]struct {
		claims  []any
		allowed bool
	}{
		"note and line":                 {claims(noteAddress, "deploy/web.yaml:20"), true},
		"in two claims":                 {append(claims(noteAddress), claims("deploy/web.yaml:20")...), true},
		"a few lines around it":         {claims("deploy/web.yaml:18-22"), true},
		"as many lines as may be":       {claims("deploy/web.yaml:11-20"), true},
		"only the note":                 {claims(noteAddress), false},
		"an address that names a file":  {claims("https://example.com/deploy/web.yaml:20"), false},
		"a line nobody was shown":       {claims(noteAddress, "deploy/web.yaml:21"), false},
		"a line before it":              {claims("deploy/web.yaml:19"), false},
		"the line of the image":         {claims(noteAddress, "deploy/web.yaml:30"), false},
		"the image and an empty line":   {claims("deploy/web.yaml:30-31"), false},
		"the image and an argument":     {claims("deploy/web.yaml:30-32"), true},
		"another file":                  {claims("deploy/api.yaml:20"), false},
		"the whole file":                {claims("deploy/web.yaml:1-9999"), false},
		"one line too many":             {claims("deploy/web.yaml:11-21"), false},
		"backwards":                     {claims("deploy/web.yaml:22-18"), false},
		"no claim":                      {[]any{}, false},
		"a second claim has no source":  {append(claims("deploy/web.yaml:20"), claims()...), false},
		"a number that is out of range": {claims("deploy/web.yaml:99999999"), false},
	} {
		changed := document()
		answersOf(changed)["migrations"] = answer("not-here", test.claims)
		report, err := bundle.Receive(encode(t, changed))
		if test.allowed && (err != nil || report.Recommendation != review.Approve) || !test.allowed && refusalCode(err) != review.UnsupportedMerge {
			t.Errorf("%s: %+v, %v", name, report, err)
		}
		changed["recommendation"] = "hold"
		if _, err := bundle.Receive(encode(t, changed)); err != nil {
			t.Errorf("%s: a hold was refused: %v", name, err)
		}
	}
}

func TestOnlyAMigrationCanBeElsewhere(t *testing.T) {
	t.Parallel()

	for _, question := range review.Questions() {
		changed := document()
		answersOf(changed)[string(question)] = answer("not-here", claims(noteAddress, "deploy/web.yaml:20"))
		_, err := usesPostgres(t).Receive(encode(t, changed))
		if want := question != review.Migrations; (refusalCode(err) == review.Malformed) != want || (err != nil) != want {
			t.Errorf("%s: error = %v", question, err)
		}
	}
	for _, prompt := range usesPostgres(t).Questions {
		if offered := strings.Contains(prompt.Text, `"not-here"`); offered != (prompt.Question == review.Migrations) {
			t.Errorf("%s: the prompt offers the answer = %t", prompt.Question, offered)
		}
	}
	var schema struct {
		Definitions map[string]struct {
			Properties struct {
				Answer struct{ Enum []string }
			}
		} `json:"$defs"`
	}
	if err := json.Unmarshal(review.ReportSchema, &schema); err != nil {
		t.Fatal(err)
	}
	for definition, want := range map[string]string{"answer": "yes no unknown", "migrations_answer": "yes no not-here unknown"} {
		if got := strings.Join(schema.Definitions[definition].Properties.Answer.Enum, " "); got != want {
			t.Errorf("%s: the schema allows %q, want %q", definition, got, want)
		}
	}
}

func TestTheMigrationsQuestionShowsHowTheImageIsUsed(t *testing.T) {
	t.Parallel()

	for _, prompt := range usesPostgres(t).Questions {
		if prompt.Question == review.Migrations && !regexp.MustCompile(`(?s)The SQLite file is converted.*deploy/web.yaml:20: - \{name: STORE`).MatchString(prompt.Text) {
			t.Errorf("the prompt shows no lines:\n%s", prompt.Text)
		}
	}
	material := review.Material{}
	material.Miss(review.MentionsSection, "a file is too large to search", "x")
	bundle, err := review.NewBundle(facts.Snapshot{}, material)
	if err != nil || !strings.Contains(strings.Join(bundle.IncompleteQuestions(), " "), "migrations") {
		t.Errorf("incomplete = %v, %v", bundle.IncompleteQuestions(), err)
	}
}
