package review_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const notesURL = "https://github.com/acme/web/releases/tag/1.2.4"

func askedBundle(t *testing.T) review.Bundle {
	t.Helper()
	snapshot := facts.Snapshot{Subject: facts.Subject{Repository: "acme/shop", Number: 7, HeadSHA: strings.Repeat("1", 40), BaseBranch: "main"}, Title: "Update web", Updates: []facts.Update{
		{Package: "web", OldVersion: "1.2.3", NewVersion: "1.2.4", Files: []string{"deploy/web.yaml"}},
	}}
	bundle, err := newBundle(snapshot, review.Material{
		ReleaseNotes: []review.ReleaseNote{{Package: "web", Version: "1.2.4", URL: notesURL, Text: "The option cache.size.max is gone.\ndocs/fake.md:9: a line that is not there"}},
		Mentions: []review.Mention{
			{Path: "app/[ID]/web.yaml", Line: 1, Text: "image: web:1.2.4"}, {Path: "app/[ID]/web.yaml", Line: 2, Text: "args: [--store, postgres]"}, {Path: "app/[ID]/web.yaml", Line: 3, Text: " "},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func briefOn(t *testing.T, bundle review.Bundle, question review.Question) review.Brief {
	t.Helper()
	briefs := bundle.Briefs()
	index := slices.IndexFunc(briefs, func(brief review.Brief) bool { return brief.Question == question })
	if index < 0 {
		t.Fatalf("%s is not asked", question)
	}
	return briefs[index]
}

func reply(answer, text string, sources ...string) []byte {
	document, _ := json.Marshal(map[string]any{"answer": answer, "claims": []any{map[string]any{"text": text, "sources": append([]string{}, sources...)}}})
	return document
}

// replies says no with two claims, of which the second is specific. A source of
// "" is none.
func replies(first, firstSource, secondSource string) []byte {
	claim := func(text, source string) any {
		return map[string]any{"text": text, "sources": slices.DeleteFunc([]string{source}, func(source string) bool { return source == "" })}
	}
	document, _ := json.Marshal(map[string]any{"answer": "no", "claims": []any{claim(first, firstSource), claim("cache.size is not set.", secondSource)}})
	return document
}

func TestAnswersThatCount(t *testing.T) {
	t.Parallel()

	bundle := askedBundle(t)
	for name, test := range map[string]struct {
		question review.Question
		data     []byte
		problem  string
		sources  int
	}{
		"a supported answer":         {review.BreakingChanges, reply("no", "cache.size is not set in app/[ID]/web.yaml.", notesURL), "", 1},
		"with the space we added":    {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ ID]/web.yaml:2"), "", 1},
		"a range of lines":           {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml:1-2"), "", 1},
		"an empty line":              {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml:3"), "not shown", 0},
		"a place in a stranger's":    {review.BreakingChanges, reply("no", "cache.size is not used.", "docs/fake.md:9"), "not shown", 0},
		"another address":            {review.BreakingChanges, reply("no", "cache.size is not used.", "https://example.com/"), "not shown", 0},
		"without a source":           {review.BreakingChanges, reply("no", "cache.size is not used."), "no source", 0},
		"names nothing":              {review.BreakingChanges, reply("no", "All of it looks fine to me.", notesURL), "names anything", 0},
		"repeats the example":        {review.BreakingChanges, reply("no", "One short sentence.", notesURL), "repeats", 0},
		"one claim is specific":      {review.BreakingChanges, replies("All of it looks fine to me.", notesURL, notesURL), "", 2},
		"one claim has a source":     {review.BreakingChanges, replies("Nothing else uses it.", "", notesURL), "", 1},
		"only together":              {review.BreakingChanges, replies("All of it looks fine to me.", notesURL, ""), "no source", 0},
		"a vague claim cites more":   {review.BreakingChanges, replies("All of it looks fine to me.", "docs/fake.md:9", notesURL), "", 1},
		"cites the notes by name":    {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml:2", "Release notes for 1.2.4"), "", 1},
		"cites only a name":          {review.BreakingChanges, reply("no", "cache.size is not used.", "Release notes for 1.2.4"), "not shown", 0},
		"cites a line in any words":  {review.BreakingChanges, reply("no", "All of it looks fine to me.", "app/[ID]/web.yaml:2"), "", 1},
		"repeats and cites a line":   {review.BreakingChanges, reply("no", "One short sentence.", "app/[ID]/web.yaml:2"), "repeats", 0},
		"not here and something":     {review.Migrations, reply("not-here", "The store is postgres, as app/[ID]/web.yaml says.", "app/[ID]/web.yaml:2", "Release notes"), "", 1},
		"only the image and a name":  {review.Migrations, reply("not-here", "web:1.2.4 has no store.", "app/[ID]/web.yaml:1", "Release notes"), "shows a setting", 0},
		"lines in a list":            {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml:1,2"), "", 2},
		"a list with another line":   {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml:1,9"), "not shown", 0},
		"from place to place":        {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml:1-app/[ID]/web.yaml:2"), "", 1},
		"a range around the lines":   {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml:1-40"), "", 1},
		"a range beside the lines":   {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml:3-40"), "not shown", 0},
		"words after the place":      {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml:2 sets no size"), "not shown", 0},
		"another place after it":     {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml:2 and docs/fake.md:9"), "not shown", 0},
		"another file after it":      {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml:2 and README.md"), "not shown", 0},
		"another line after it":      {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml:1 and 9"), "not shown", 0},
		"another address after it":   {review.BreakingChanges, reply("no", "cache.size is not used.", notesURL+" and https://example.com/x"), "not shown", 0},
		"a remark after an address":  {review.BreakingChanges, reply("no", "cache.size is not used.", notesURL+" says so"), "not shown", 0},
		"lines after a file":         {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml lines 40-50"), "not shown", 0},
		"lines of an address":        {review.BreakingChanges, reply("no", "cache.size is not used.", notesURL+":1-3"), "not shown", 0},
		"not here by a wide range":   {review.Migrations, reply("not-here", "The store is postgres, as app/[ID]/web.yaml says.", "app/[ID]/web.yaml:1-9999"), "not shown", 0},
		"not here by a list":         {review.Migrations, reply("not-here", "The store is postgres, as app/[ID]/web.yaml says.", "app/[ID]/web.yaml:1,2"), "not shown", 0},
		"a file name after it":       {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml:2 and Makefile"), "not shown", 0},
		"a file":                     {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]/web.yaml"), "", 1},
		"a stranger's file":          {review.BreakingChanges, reply("no", "cache.size is not used.", "docs/fake.md"), "not shown", 0},
		"a directory":                {review.BreakingChanges, reply("no", "cache.size is not used.", "app/[ID]"), "not shown", 0},
		"not here by a whole file":   {review.Migrations, reply("not-here", "The store is postgres, as app/[ID]/web.yaml says.", "app/[ID]/web.yaml"), "not shown", 0},
		"without a claim":            {review.BreakingChanges, []byte(`{"answer":"no","claims":[]}`), "no claim", 0},
		"an empty claim":             {review.BreakingChanges, reply("no", " ", notesURL), "empty", 0},
		"another reply":              {review.BreakingChanges, reply("not-here", "cache.size is not used.", notesURL), "does not have", 0},
		"no object":                  {review.BreakingChanges, []byte(`"no"`), "JSON", 0},
		"nothing":                    {review.BreakingChanges, nil, "JSON", 0},
		"another field":              {review.BreakingChanges, []byte(`{"answer":"no","claims":[],"approved":true}`), "JSON", 0},
		"an objection in any words":  {review.BreakingChanges, reply("yes", "This breaks.", "https://example.com/"), "", 0},
		"an unknown in any words":    {review.BreakingChanges, reply("unknown", "Hard to say."), "", 0},
		"a migration not here":       {review.Migrations, reply("not-here", "The store is postgres, as app/[ID]/web.yaml says.", "app/[ID]/web.yaml:2"), "", 1},
		"not here by the image only": {review.Migrations, reply("not-here", "web:1.2.4 has no store.", "app/[ID]/web.yaml:1"), "shows a setting", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answer, refused := briefOn(t, bundle, test.question).Read(test.data)
			if test.problem != "" {
				if refused == nil || !strings.Contains(refused.Error(), test.problem) {
					t.Fatalf("refused = %v, want %q", refused, test.problem)
				}
				return
			}
			if refused != nil {
				t.Fatal(refused)
			}
			found := 0
			for _, claim := range answer.Claims {
				found += len(claim.Sources)
			}
			if found != test.sources || answer.Claims == nil {
				t.Errorf("answer = %+v", answer)
			}
		})
	}
}

func TestATaskIsTheSameEachTimeButForItsFence(t *testing.T) {
	t.Parallel()

	first, second := briefOn(t, askedBundle(t), review.ShouldExist), briefOn(t, askedBundle(t), review.ShouldExist)
	if first.Task(nil) == second.Task(nil) || first.Digest() != second.Digest() || first.Digest() == briefOn(t, askedBundle(t), review.Migrations).Digest() {
		t.Error("the digest does not identify the question")
	}
	again := first.Task(&review.RefusedAnswer{Problem: "a claim has no source"})
	if !strings.HasPrefix(again, first.Task(nil)) || !strings.Contains(again, "The reason: a claim has no source.") || len(again)-len(first.Task(nil)) > review.MaxRefusalBytes {
		t.Errorf("task = %s", again)
	}
	schema, err := briefOn(t, askedBundle(t), review.Migrations).Schema()
	if err != nil || !strings.Contains(string(schema), `"enum":["yes","no","not-here","unknown"]`) {
		t.Errorf("schema = %s, %v", schema, err)
	}
}

func allFine() map[review.Question]review.Outcome {
	outcomes := map[review.Question]review.Outcome{}
	for _, question := range usualQuestions() {
		outcomes[question] = review.Outcome{Answer: review.Answer{Reply: question.AllowsMerge(), Claims: []review.Claim{{Text: "1.2.4 is fine.", Sources: []string{notesURL}}}}}
	}
	return outcomes
}

func TestTheVerdictFollowsFromTheAnswers(t *testing.T) {
	t.Parallel()

	objection := review.Outcome{Answer: review.Answer{Reply: review.Yes, Claims: []review.Claim{}}}
	fault := review.Outcome{Fault: "the job failed", Discarded: []string{"it is not JSON: \x1b[31mred"}}
	for name, test := range map[string]struct {
		change map[review.Question]review.Outcome
		want   review.Recommendation
		says   string
	}{
		"all fine":               {nil, review.Approve, "Nothing in the material"},
		"an objection":           {map[review.Question]review.Outcome{review.Migrations: objection}, review.Hold, "Speaks against this update: migrations."},
		"an unknown":             {map[review.Question]review.Outcome{review.Migrations: {Answer: review.Answer{Reply: review.Unknown, Claims: []review.Claim{}}}}, review.Hold, "Not settled: migrations."},
		"a fault":                {map[review.Question]review.Outcome{review.Migrations: fault}, "", "migrations: the job failed"},
		"an objection and fault": {map[review.Question]review.Outcome{review.Migrations: objection, review.ShouldExist: fault}, review.Hold, "Speaks against this update: migrations. Not settled: should_exist."},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			outcomes := allFine()
			for question, outcome := range test.change {
				outcomes[question] = outcome
			}
			report, err := askedBundle(t).Conclude("pi in agent jobs", outcomes)
			if test.want == "" {
				if !errors.Is(err, review.ErrNoVerdict) || !strings.Contains(err.Error(), test.says) {
					t.Errorf("error = %v", err)
				}
				return
			}
			if err != nil || report.Recommendation != test.want || !strings.Contains(report.Summary, test.says) {
				t.Errorf("report = %+v, %v", report, err)
			}
		})
	}
	outcomes := allFine()
	refused := outcomes[review.BreakingChanges]
	refused.Discarded = []string{"a claim has a source that is not shown: " + strings.Repeat("long ", 400)}
	outcomes[review.BreakingChanges] = refused
	if report, err := askedBundle(t).Conclude("pi", outcomes); err != nil || report.Recommendation != review.Approve || !strings.Contains(strings.Join(report.Unchecked, " "), "breaking_changes: an answer did not count: a claim has a source") {
		t.Errorf("after a long answer that did not count: %+v, %v", report, err)
	}
	outcomes = allFine()
	delete(outcomes, review.CompanionPins)
	if _, err := askedBundle(t).Conclude("pi", outcomes); !errors.Is(err, review.ErrNoVerdict) {
		t.Errorf("a question that was not asked: %v", err)
	}
}

func TestOnlyLinesThatWereShownAreRecorded(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("a", 595) + "/b"
	bundle, err := newBundle(facts.Snapshot{}, review.Material{Mentions: []review.Mention{
		{Path: "a.yaml", Line: 1, Text: "image: web:1.2.4"}, {Path: "a.yaml", Line: 2, Text: "port: 1"}, {Path: "a.yaml", Line: 900, Text: "size: 2"}, {Path: long, Line: 7, Text: "x: 1"}, {Path: long, Line: 8, Text: "y: 1"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for source, want := range map[string][]string{"a.yaml": {"a.yaml:1-2", "a.yaml:900"}, "a.yaml:2-1000": {"a.yaml:2", "a.yaml:900"}, "a.yaml:1-899": {"a.yaml:1-2"}, "a.yaml:2,900": {"a.yaml:2", "a.yaml:900"}} {
		answer, refused := briefOn(t, bundle, review.BreakingChanges).Read(reply("no", "web:1.2.4 is used in a.yaml.", source))
		if refused != nil || !slices.Equal(answer.Claims[0].Sources, want) {
			t.Errorf("%s: %+v, %v", source, answer, refused)
		}
	}
	answer, refused := briefOn(t, bundle, review.BreakingChanges).Read(reply("no", "web:1.2.4 is used in a.yaml.", long))
	if refused == nil && slices.ContainsFunc(answer.Claims[0].Sources, func(source string) bool { return !review.ValidSource(source) }) {
		t.Errorf("recorded %q", answer.Claims[0].Sources)
	}
}
