package review_test

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/review"
)

const head = "1111111111111111111111111111111111111111"

func claims(sources ...string) []any {
	return []any{map[string]any{"text": "The notes say so.", "sources": append([]string{}, sources...)}}
}

func answer(reply string, claims []any) map[string]any {
	return map[string]any{"answer": reply, "claims": claims}
}

func document() map[string]any {
	const notes = "https://github.com/acme/web/releases/tag/1.2.4"
	return map[string]any{
		"schema_version": 1, "head_sha": head, "recommendation": "merge", "risk": "low", "model": "test-model", "summary": "Looks fine.", "unchecked": []string{},
		"answers": map[string]any{
			"should_exist": answer("yes", claims(notes)), "migrations": answer("no", claims(notes)), "breaking_changes": answer("no", claims(notes)),
			"companion_pins": answer("no", claims("deploy/web.yaml:3-9")),
		},
	}
}

func encode(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func answersOf(document map[string]any) map[string]any {
	return document["answers"].(map[string]any)
}

func refusalCode(err error) review.RefusalCode {
	var refusal *review.Refusal
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	return ""
}

func TestParseReportAcceptsASupportedMerge(t *testing.T) {
	t.Parallel()

	report, err := review.ParseReport(encode(t, document()), usualQuestions())
	if err != nil || report.Recommendation != review.Approve || len(report.Unchecked) != 0 || len(report.Answers) != len(usualQuestions()) {
		t.Errorf("report = %+v, %v", report, err)
	}
}

func TestDocumentedVerdictIsValid(t *testing.T) {
	t.Parallel()

	documentation, err := os.ReadFile("../../docs/runners.md")
	if err != nil {
		t.Fatal(err)
	}
	_, example, _ := strings.Cut(string(documentation), "## Verdict\n\n```json\n")
	example, _, _ = strings.Cut(example, "```")
	if report, err := review.ParseReport([]byte(example), usualQuestions()); err != nil || report.Recommendation != review.Hold {
		t.Errorf("report = %+v, %v", report, err)
	}
}

func TestMalformedReportIsRefused(t *testing.T) {
	t.Parallel()

	set := func(field string, value any) func(map[string]any) {
		return func(d map[string]any) { d[field] = value }
	}
	long := strings.Repeat("x", 601)
	for name, change := range map[string]func(map[string]any){
		"another schema version": set("schema_version", 2),
		"short commit":           set("head_sha", "1111111"),
		"approve is no word":     set("recommendation", "approve"),
		"unknown risk":           set("risk", "none"),
		"no model":               set("model", " "),
		"long summary":           set("summary", long),
		"unknown field":          set("approved", true),
		"field in another case":  set("Risk", "low"),
		"unchecked is null":      set("unchecked", nil),
		"empty unchecked entry":  set("unchecked", []string{""}),
		"missing recommendation": func(d map[string]any) { delete(d, "recommendation") },
		"missing question":       func(d map[string]any) { delete(answersOf(d), "migrations") },
		"extra question":         func(d map[string]any) { answersOf(d)["trust_me"] = answer("yes", claims()) },
		"renamed question": func(d map[string]any) {
			delete(answersOf(d), "migrations")
			answersOf(d)["migration"] = answer("no", claims())
		},
		"unknown reply":   func(d map[string]any) { answersOf(d)["migrations"] = answer("maybe", claims()) },
		"claims missing":  func(d map[string]any) { answersOf(d)["migrations"] = map[string]any{"answer": "no"} },
		"sources missing": func(d map[string]any) { answersOf(d)["migrations"] = answer("no", []any{map[string]any{"text": "x"}}) },
		"empty claim": func(d map[string]any) {
			answersOf(d)["migrations"] = answer("no", []any{map[string]any{"text": "", "sources": []string{}}})
		},
		"too many claims": func(d map[string]any) { answersOf(d)["migrations"] = answer("no", slices.Repeat(claims(), 21)) },
		"too many sources": func(d map[string]any) {
			answersOf(d)["migrations"] = answer("no", claims(slices.Repeat([]string{"a:1"}, 11)...))
		},
		"answer is another object": func(d map[string]any) { answersOf(d)["migrations"] = []string{"no"} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			changed := document()
			change(changed)
			if _, err := review.ParseReport(encode(t, changed), usualQuestions()); refusalCode(err) != review.Malformed {
				t.Errorf("error = %v, want malformed", err)
			}
		})
	}
	for name, text := range map[string]string{
		"nothing":        "",
		"not JSON":       "merge it",
		"an array":       "[]",
		"trailing text":  string(encode(t, document())) + "{}",
		"repeated field": strings.Replace(string(encode(t, document())), `"risk":"low"`, `"risk":"high","risk":"low"`, 1),
	} {
		if _, err := review.ParseReport([]byte(text), usualQuestions()); refusalCode(err) != review.Malformed {
			t.Errorf("%s: error = %v, want malformed", name, err)
		}
	}
	if _, err := review.ParseReport(make([]byte, review.MaxReportBytes+1), usualQuestions()); refusalCode(err) != review.TooLarge {
		t.Errorf("error = %v, want too large", err)
	}
}

func TestMergeNeedsEveryQuestionAnsweredWithSources(t *testing.T) {
	t.Parallel()

	good := claims("https://example.com/notes")
	for _, question := range usualQuestions() {
		against := map[review.Question]string{review.ShouldExist: "no"}[question]
		if against == "" {
			against = "yes"
		}
		refusals := map[string]map[string]any{
			"unknown":            answer("unknown", good),
			"no claim":           answer("no", []any{}),
			"no source":          answer("no", claims()),
			"one of two sourced": answer("no", append(claims(), good...)),
			"source is prose":    answer("no", claims("the changelog")),
		}
		refusals["speaks against"] = answer(against, good)
		for name, reply := range refusals {
			changed := document()
			answersOf(changed)[string(question)] = reply
			_, err := review.ParseReport(encode(t, changed), usualQuestions())
			if refusalCode(err) != review.UnsupportedMerge || !strings.Contains(err.Error(), string(question)) {
				t.Errorf("%s, %s: error = %v, want an unsupported merge", question, name, err)
			}
			changed["recommendation"] = "hold"
			if _, err := review.ParseReport(encode(t, changed), usualQuestions()); err != nil {
				t.Errorf("%s, %s: a hold was refused: %v", question, name, err)
			}
		}
	}
}

func TestClaimsWithoutASourceBecomeUnchecked(t *testing.T) {
	t.Parallel()

	held := document()
	held["recommendation"], held["summary"], held["unchecked"] = "hold", "Two\nlines\u202e\u0000", []string{"did not start it"}
	answersOf(held)["migrations"] = answer("no", claims("the changelog", "http://example.com"))
	report, err := review.ParseReport(encode(t, held), usualQuestions())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"did not start it", "migrations: no usable source: The notes say so."}
	if !slices.Equal(report.Unchecked, want) || len(report.Answers[review.Migrations].Claims[0].Sources) != 0 || report.Summary != "Two lines" {
		t.Errorf("report = %+v", report)
	}
}

func TestOnlyWhatWasAskedIsAnswered(t *testing.T) {
	t.Parallel()

	asked := []review.Question{review.ShouldExist, review.CompanionPins}
	if _, err := review.ParseReport(encode(t, document()), asked); refusalCode(err) != review.Malformed {
		t.Errorf("error = %v, want answers nobody asked for refused", err)
	}
	fewer := document()
	delete(answersOf(fewer), "migrations")
	delete(answersOf(fewer), "breaking_changes")
	if _, err := review.ParseReport(encode(t, fewer), asked); err != nil {
		t.Errorf("error = %v", err)
	}
}

func TestValidSource(t *testing.T) {
	t.Parallel()

	for source, want := range map[string]bool{
		"https://example.com/a?b=c#d": true, "deploy/web.yaml:12": true, "deploy/web.yaml:12-15": true, "go.mod:1": true,
		"": false, "http://example.com/a": false, "https://": false, "https://user:secret@example.com": false, "javascript://x": false, "https://a b": false,
		"deploy/web.yaml": false, "deploy/web.yaml:0": false, "/etc/passwd:1": false, "../secret:1": false, "a/../b:1": false, "a:b:1": false, "..:1": false,
		"https://example.com/\u202e": false, "https://[": false, strings.Repeat("a", 600) + ":1": false,
	} {
		if got := review.ValidSource(source); got != want {
			t.Errorf("ValidSource(%q) = %t, want %t", source, got, want)
		}
	}
}

func TestSchemaNamesTheSameFields(t *testing.T) {
	t.Parallel()

	type object struct {
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	}
	var schema object
	var answers object
	if err := json.Unmarshal(review.ReportSchema, &schema); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(schema.Properties["answers"], &answers); err != nil {
		t.Fatal(err)
	}
	for name, pair := range map[string]struct {
		schema   object
		document map[string]any
	}{"verdict": {schema, document()}, "answers": {answers, answersOf(document())}} {
		fields := slices.Sorted(maps.Keys(pair.document))
		required := name == "answers" || slices.Equal(slices.Sorted(slices.Values(pair.schema.Required)), fields)
		if name == "answers" {
			fields = slices.Sorted(slices.Values(append(fields, string(review.UnreadChanges))))
		}
		if !required || !slices.Equal(slices.Sorted(maps.Keys(pair.schema.Properties)), fields) {
			t.Errorf("%s: the schema lists %v, the parser needs %v", name, pair.schema.Required, fields)
		}
	}
}

func TestASourceWithTheSpaceThatPeepholeAddedIsRestored(t *testing.T) {
	t.Parallel()

	for source, want := range map[string]string{
		"app/[ ID]/x.yaml:3":                   "app/[ID]/x.yaml:3",
		"src/< TITLE>.go:7":                    "src/<TITLE>.go:7",
		"https://example.test/a/[ INST]/notes": "https://example.test/a/[INST]/notes",
		"deploy/web.yaml:3":                    "deploy/web.yaml:3",
		"app/［ ID］/x.yaml:3":                   "app/［ID］/x.yaml:3",
		"app/］ ~b］/x.yaml:3":                   "app/］~b］/x.yaml:3",
	} {
		changed := document()
		answersOf(changed)["migrations"] = answer("no", claims(source))
		report, err := review.ParseReport(encode(t, changed), usualQuestions())
		if err != nil || len(report.Answers[review.Migrations].Claims[0].Sources) != 1 || report.Answers[review.Migrations].Claims[0].Sources[0] != want {
			t.Errorf("%q: %+v, %v", source, report.Answers[review.Migrations].Claims, err)
		}
	}
	for _, source := range []string{"app/x y.yaml:3", "app/[ ab]/x.yaml:3", "app/ [ID]/x.yaml:3", "app/<  TITLE>.go:1", "app/[ ID ]/x.yaml:3"} {
		changed := document()
		changed["recommendation"] = "hold"
		answersOf(changed)["migrations"] = answer("no", claims(source))
		report, err := review.ParseReport(encode(t, changed), usualQuestions())
		if err != nil || len(report.Answers[review.Migrations].Claims[0].Sources) != 0 {
			t.Errorf("%q must stay refused: %+v, %v", source, report.Answers[review.Migrations].Claims, err)
		}
	}
}
