package review_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

var errParts = errors.New("the release notes need more than one part")

// newBundle is for material whose release notes fit one prompt.
func newBundle(snapshot facts.Snapshot, material review.Material) (review.Bundle, error) {
	bundles, err := review.NewBundles(snapshot, material)
	if err != nil {
		return review.Bundle{}, err
	}
	if len(bundles) != 1 {
		return review.Bundle{}, errParts
	}
	return bundles[0], nil
}

const (
	noteBytes   = 16 << 10
	promptBytes = 48 << 10
	mostParts   = 10
	mostNotes   = 4
)

// releases returns notes of the given sizes, newest first. Each begins and
// ends with a sentence of its own.
func releases(sizes ...int) []review.ReleaseNote {
	notes := make([]review.ReleaseNote, len(sizes))
	for index, size := range sizes {
		first, last := fmt.Sprintf("first sentence of %d.", index), fmt.Sprintf("last sentence of %d.", index)
		notes[index] = review.ReleaseNote{
			Package: "web", Version: fmt.Sprintf("1.2.%d", index), URL: fmt.Sprintf("https://example.com/%d", index),
			Text: first + strings.Repeat(" word", (size-len(first)-len(last))/len(" word")) + last,
		}
	}
	return notes
}

func bundlesFor(t *testing.T, notes []review.ReleaseNote) []review.Bundle {
	t.Helper()
	bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{ReleaseNotes: notes, Mentions: []review.Mention{{Path: "deploy/web.yaml", Line: 3, Text: "image: web"}}})
	if err != nil {
		t.Fatal(err)
	}
	return bundles
}

func TestEveryReleaseIsReadCompletelyInOnePart(t *testing.T) {
	t.Parallel()

	notes := releases(8<<10, 19<<10, 13<<10, 11<<10, 17<<10, 9<<10)
	bundles := bundlesFor(t, notes)
	if len(bundles) != 2 || len(review.Obstacles(bundles)) != 0 {
		t.Fatalf("%d parts, obstacles %v", len(bundles), review.Obstacles(bundles))
	}
	var shown []review.ReleaseNote
	for index, bundle := range bundles {
		shown = append(shown, bundle.Material.ReleaseNotes...)
		if bundle.Part != index+1 || bundle.Parts != len(bundles) || len(bundle.IncompleteQuestions()) != 0 {
			t.Errorf("part %d of %d, incomplete %v", bundle.Part, bundle.Parts, bundle.IncompleteQuestions())
		}
		for _, prompt := range bundle.Questions {
			for _, note := range notes {
				wanted := prompt.Question != review.CompanionPins && slices.Contains(bundle.Material.ReleaseNotes, note)
				if strings.Contains(prompt.Text, note.URL+"\n"+note.Text) != wanted || strings.Contains(prompt.Text, note.Text[:20]) != wanted {
					t.Errorf("part %d, %s: shows %s = %t", bundle.Part, prompt.Question, note.Version, !wanted)
				}
			}
			said := strings.Contains(prompt.Text, "This part has the notes of some releases only.")
			place := fmt.Sprintf("This is part %d of 2 of this review, because not everything fits here. Every part is read separately,", bundle.Part)
			if !strings.Contains(prompt.Text, place) || said != (prompt.Question != review.CompanionPins) || strings.Contains(prompt.Text, "the notes of every one of those versions") {
				t.Errorf("part %d, %s does not say what it shows:\n%s", bundle.Part, prompt.Question, prompt.Text[:3000])
			}
		}
	}
	if !slices.Equal(shown, notes) {
		t.Error("a release is missing, twice there or out of order")
	}
}

func TestOnlyQuestionsAboutReleaseNotesAreAskedAgain(t *testing.T) {
	t.Parallel()

	bundles := bundlesFor(t, releases(noteBytes*2, noteBytes*2))
	if len(bundles) != 2 || !slices.Equal(bundles[0].Asked(), review.Questions()) || !slices.Equal(bundles[1].Asked(), []review.Question{review.ShouldExist, review.Migrations, review.BreakingChanges}) {
		t.Errorf("%d parts, asked %v", len(bundles), bundles[len(bundles)-1].Asked())
	}
}

func TestNotesThatFitAreAskedAboutOnce(t *testing.T) {
	t.Parallel()

	for name, notes := range map[string][]review.ReleaseNote{"none": nil, "several": releases(noteBytes, noteBytes, noteBytes/2)} {
		bundles := bundlesFor(t, notes)
		if len(bundles) != 1 || bundles[0].Part != 1 || bundles[0].Parts != 1 || strings.Contains(bundles[0].Questions[1].Text, "This is part") {
			t.Errorf("%s: %d parts", name, len(bundles))
		}
	}
}

func TestTooManyPartsGoToAPerson(t *testing.T) {
	t.Parallel()

	most := slices.Repeat([]int{noteBytes * 2}, mostNotes)
	if bundles := bundlesFor(t, releases(most...)); len(bundles) != mostNotes || len(review.Obstacles(bundles)) != 0 {
		t.Errorf("%d parts, obstacles %v", len(bundles), review.Obstacles(bundles))
	}
	bundles := bundlesFor(t, releases(append(most, noteBytes*2)...))
	want := []review.Obstacle{{Kind: review.IncompleteMaterial, Detail: "the release notes: they are too long to be asked about in parts"}}
	if len(bundles) != mostNotes || !slices.Equal(review.Obstacles(bundles), want) {
		t.Errorf("%d parts, obstacles %v", len(bundles), review.Obstacles(bundles))
	}
	for _, bundle := range bundles {
		if got := bundle.IncompleteQuestions(); !slices.Equal(got, []string{"should_exist", "migrations", "breaking_changes"}) {
			t.Errorf("part %d can support a merge: incomplete = %v", bundle.Part, got)
		}
	}
}

func TestAReleaseThatFitsNoPromptGoesToAPerson(t *testing.T) {
	t.Parallel()

	bundles := bundlesFor(t, releases(noteBytes, promptBytes+1, noteBytes))
	want := []review.Obstacle{{Kind: review.IncompleteMaterial, Detail: "the release notes: it was cut to fit this prompt"}}
	if len(bundles) != 3 || !slices.Equal(review.Obstacles(bundles), want) {
		t.Errorf("%d parts, obstacles %v", len(bundles), review.Obstacles(bundles))
	}
}

func TestPartsAreMeasuredAsTheyAreShown(t *testing.T) {
	t.Parallel()

	notes := releases(noteBytes/2, noteBytes/2)
	for index := range notes {
		notes[index].Text += strings.Repeat("<b", noteBytes*3/8)
	}
	if bundles := bundlesFor(t, notes); len(bundles) != 2 || len(review.Obstacles(bundles)) != 0 {
		t.Errorf("%d parts, obstacles %v", len(bundles), review.Obstacles(bundles))
	}
}

func TestAPartIsKnownByItsPlaceAndItsNotes(t *testing.T) {
	t.Parallel()

	keys := map[string]bool{}
	same, other := releases(noteBytes*2, noteBytes*2), releases(noteBytes*2)
	same[1] = same[0]
	for _, bundle := range append(bundlesFor(t, same), bundlesFor(t, append(other, releases(noteBytes*2-100)...))...) {
		key, err := bundle.PartKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[key] = true
	}
	reworded := bundlesFor(t, other)[0]
	reworded.QuestionsVersion++
	if key, err := reworded.PartKey(); err != nil || keys[key] {
		t.Errorf("answers to other questions count: %s, %v", key, err)
	}
	if len(keys) != 3 {
		t.Errorf("%d keys for two places with the same notes and one with others", len(keys))
	}
}

func part(recommendation review.Recommendation, risk review.Risk, question review.Question, reply review.Reply, text string) review.Report {
	return review.Report{
		Version: review.ReportVersion, HeadSHA: head, Recommendation: recommendation, Risk: risk, Model: "model", Summary: text,
		Answers:   map[review.Question]review.Answer{question: {Reply: reply, Claims: []review.Claim{{Text: text, Sources: []string{"a.yaml:1"}}}}},
		Unchecked: []string{"Did not start it.", "unchecked " + text},
	}
}

func TestAnyObjectionCountsWhereverItStands(t *testing.T) {
	t.Parallel()

	fine := func(question review.Question) review.Report {
		return part(review.Approve, review.LowRisk, question, question.AllowsMerge(), "fine")
	}
	for _, question := range review.Questions() {
		for _, test := range []struct {
			odd            review.Report
			reply          review.Reply
			recommendation review.Recommendation
			risk           review.Risk
		}{
			{part(review.Hold, review.MediumRisk, question, question.SpeaksAgainst(), "odd"), question.SpeaksAgainst(), review.Hold, review.MediumRisk},
			{part(review.Hold, review.LowRisk, question, review.Unknown, "odd"), review.Unknown, review.Hold, review.LowRisk},
			{part(review.Approve, review.HighRisk, question, review.NotHere, "odd"), review.NotHere, review.Approve, review.HighRisk},
			{fine(question), question.AllowsMerge(), review.Approve, review.LowRisk},
		} {
			for position := range 3 {
				combined := review.Combine(slices.Insert([]review.Report{fine(question), fine(question)}, position, test.odd))
				if combined.Answers[question].Reply != test.reply || combined.Recommendation != test.recommendation || combined.Risk != test.risk || len(combined.Answers[question].Claims) != 3 {
					t.Errorf("%s, %s at %d: %+v", question, test.reply, position, combined)
				}
			}
		}
	}
}

func TestCombinedVerdictsKeepWhatEachPartSaid(t *testing.T) {
	t.Parallel()

	first := part(review.Approve, review.LowRisk, review.CompanionPins, review.No, "one")
	second := part(review.Approve, review.LowRisk, review.Migrations, review.No, strings.Repeat("long ", 200))
	second.Model = "another"
	before, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	combined := review.Combine([]review.Report{first, second})
	if len(combined.Answers) != 2 || combined.Model != "model, another" || !strings.HasPrefix(combined.Summary, "one long long") || len([]rune(combined.Summary)) > 601 || len(combined.Unchecked) != 3 {
		t.Errorf("combined = %+v", combined)
	}
	if after, err := json.Marshal(first); err != nil || string(after) != string(before) {
		t.Errorf("the first part was changed: %s, %v", after, err)
	}
}

// otherLines returns lines of documents, each about a hundredth of a prompt.
func otherLines(count int) []review.Mention {
	lines := make([]review.Mention, count)
	for index := range lines {
		lines[index] = review.Mention{Path: "docs/web.md", Line: 2*index + 1, Text: fmt.Sprintf("line %d of web.", index) + strings.Repeat(" word", promptBytes/100/len(" word"))}
	}
	return lines
}

func TestOtherLinesAreReadInPartsOfTheirOwn(t *testing.T) {
	t.Parallel()

	named := []review.Mention{{Path: "deploy/web.yaml", Line: 3, Text: "image: web"}}
	lines := otherLines(250)
	for name, test := range map[string]struct {
		notes []review.ReleaseNote
		parts int
	}{"short notes": {releases(noteBytes), 3}, "notes in two parts": {releases(noteBytes*2, noteBytes*2), 4}} {
		update := facts.Update{Datasource: facts.Container, Package: "registry.example/web", OldVersion: "1.2.3", NewVersion: "1.2.4"}
		bundles, err := review.NewBundles(facts.Snapshot{Updates: []facts.Update{update}}, review.Material{ReleaseNotes: test.notes, Mentions: named, OtherLines: lines, Rebuilt: []int{1}, NotShown: []review.NotShown{{Path: "keys.yaml", Reason: "it is encrypted"}}})
		if err != nil || len(bundles) != test.parts || len(review.Obstacles(bundles)) != 0 {
			t.Fatalf("%s: %d parts, obstacles %v, %v", name, len(bundles), review.Obstacles(bundles), err)
		}
		withNotes := test.parts - 2
		var shown []review.Mention
		for index, bundle := range bundles {
			shown = append(shown, bundle.Material.OtherLines...)
			isOther := index >= withNotes
			if isOther && (!slices.Equal(bundle.Asked(), []review.Question{review.ShouldExist}) || len(bundle.Material.ReleaseNotes) != 0) {
				t.Errorf("%s: part %d asks %v with %d notes", name, bundle.Part, bundle.Asked(), len(bundle.Material.ReleaseNotes))
			}
			for _, prompt := range bundle.Questions {
				for _, want := range []string{
					fmt.Sprintf("This is part %d of %d of this review", index+1, test.parts), "keys.yaml: it is encrypted\n", "registry.example/web: 1.2.3  -> 1.2.4",
					fmt.Sprintf("The parts after part %d have every paragraph of the repository", withNotes),
				} {
					if !strings.Contains(prompt.Text, want) {
						t.Errorf("%s: part %d, %s lacks %q", name, bundle.Part, prompt.Question, want)
					}
				}
				if strings.Contains(prompt.Text, "deploy/web.yaml:3: image: web") == isOther || isOther != (len(bundle.Material.Mentions) == 0) {
					t.Errorf("%s: part %d, %s repeats the lines of the first part, or lacks them", name, bundle.Part, prompt.Question)
				}
				if strings.Contains(prompt.Text, "Does anything here speak against this update now") != isOther || strings.Contains(prompt.Text, "Release notes, each with its source") == isOther && prompt.Question != review.CompanionPins || strings.Contains(prompt.Text, "These have new content under the same tag") == isOther && prompt.Question == review.ShouldExist {
					t.Errorf("%s: part %d, %s shows the wrong things", name, bundle.Part, prompt.Question)
				}
				for _, line := range lines {
					if strings.Contains(prompt.Text, fmt.Sprintf("file: docs/web.md\n%d: %s\n", line.Line, line.Text)) != slices.Contains(bundle.Material.OtherLines, line) {
						t.Errorf("%s: part %d and line %d", name, bundle.Part, line.Line)
					}
				}
			}
		}
		if !slices.Equal(shown, lines) {
			t.Errorf("%s: a line is missing, twice there or out of order", name)
		}
	}
}

func TestMoreOtherLinesThanPartsGoToAPerson(t *testing.T) {
	t.Parallel()

	for name, material := range map[string]review.Material{
		"alone":                   {OtherLines: otherLines(1850)},
		"with long release notes": {ReleaseNotes: releases(noteBytes*2, noteBytes*2), OtherLines: otherLines(1650)},
	} {
		bundles, err := review.NewBundles(facts.Snapshot{}, material)
		want := fmt.Sprintf("the repository lines: the paragraphs with the name of an update or a word of it are more than can be read in parts (%d lines)", len(material.OtherLines))
		if err != nil || len(bundles) > mostParts || !slices.Equal(review.Obstacles(bundles), []review.Obstacle{{Kind: review.IncompleteMaterial, Detail: want}}) {
			t.Errorf("%s: %d parts, obstacles %v, %v", name, len(bundles), review.Obstacles(bundles), err)
		}
	}
}

func TestALineThatFitsNoPromptGoesToAPerson(t *testing.T) {
	t.Parallel()

	bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{OtherLines: []review.Mention{{Path: "a.json", Line: 1, Text: strings.Repeat("web ", promptBytes)}}})
	if err != nil || len(bundles) != 2 || !slices.Equal(bundles[1].IncompleteQuestions(), []string{"should_exist"}) {
		t.Errorf("%d parts, obstacles %v, %v", len(bundles), review.Obstacles(bundles), err)
	}
}

func TestAPartIsKnownByTheLinesInIt(t *testing.T) {
	t.Parallel()

	key := func(lines []review.Mention) string {
		bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{OtherLines: lines})
		if err != nil || len(bundles) != 2 {
			t.Fatalf("%d parts, %v", len(bundles), err)
		}
		key, err := bundles[1].PartKey()
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	two, again, three := key(otherLines(2)), key(otherLines(2)), key(otherLines(3))
	if two == three || two != again {
		t.Error("the key does not follow the lines")
	}
}

func TestAParagraphStaysTogether(t *testing.T) {
	t.Parallel()

	lines := otherLines(150)
	for index := range 50 {
		lines = append(lines, review.Mention{Path: "docs/long.md", Line: index + 1, Text: strings.Repeat("word ", promptBytes/60/len("word "))})
	}
	lines[150].More.Above, lines[199].More.Below = true, true
	bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{OtherLines: lines})
	if err != nil || len(bundles) != 3 || len(review.Obstacles(bundles)) != 0 {
		t.Fatalf("%d parts, %v, %v", len(bundles), review.Obstacles(bundles), err)
	}
	const above, below = "[more lines stand directly above and are not shown]", "[more lines stand directly below and are not shown]"
	text := bundles[2].Questions[0].Text
	if len(bundles[2].Material.OtherLines) != 50 || !strings.Contains(text, "file: docs/long.md\n"+above+"\n1: word") || !strings.Contains(text, below) || strings.Count(text, "file: ") != 1 {
		t.Errorf("the last part has %d lines", len(bundles[2].Material.OtherLines))
	}
}

func TestAParagraphForMoreThanOnePromptSaysThatItGoesOn(t *testing.T) {
	t.Parallel()

	var lines []review.Mention
	for index := range 300 {
		lines = append(lines, review.Mention{Path: "docs/long.md", Line: index + 1, Text: strings.Repeat("word ", promptBytes/100/len("word "))})
	}
	bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{OtherLines: lines})
	if err != nil || len(bundles) != 3 || len(review.Obstacles(bundles)) != 0 {
		t.Fatalf("%d parts, %v, %v", len(bundles), review.Obstacles(bundles), err)
	}
	first, second := bundles[1].Material.OtherLines, bundles[2].Material.OtherLines
	if len(first)+len(second) != len(lines) || !first[len(first)-1].More.Below || !second[0].More.Above || lines[len(first)].More.Above || lines[len(first)-1].More.Below {
		t.Errorf("%d and %d lines", len(first), len(second))
	}
}

func TestAPromptWithCutTextDoesNotSayThatNothingIsMissing(t *testing.T) {
	t.Parallel()

	line := func(text string, more review.More) []review.Mention {
		return []review.Mention{{Path: "a.yaml", Line: 12, Text: text, More: more}}
	}
	const complete, cut = "Nothing is known to be missing from the text above.", "go on beyond what is shown"
	for name, test := range map[string]struct {
		lines []review.Mention
		isCut bool
	}{
		"whole": {line("web:", review.More{}), false}, "above": {line("web:", review.More{Above: true}), true},
		"below": {line("web:", review.More{Below: true}), true}, "a long line": {line("other…", review.More{Within: true}), true},
		"three dots of its own": {line("and so on…", review.More{}), false},
	} {
		for place, material := range map[string]review.Material{"one prompt": {Mentions: test.lines}, "parts": {OtherLines: test.lines}} {
			bundles, err := review.NewBundles(facts.Snapshot{}, material)
			if err != nil || len(review.Obstacles(bundles)) != 0 {
				t.Fatal(err, review.Obstacles(bundles))
			}
			text := bundles[len(bundles)-1].Questions[0].Text
			if strings.Contains(text, complete) == test.isCut || strings.Contains(text, cut) != test.isCut {
				t.Errorf("%s in %s:\n%s", name, place, text[len(text)-1500:])
			}
		}
	}
}

// TestAParagraphStandsWithTheOneThatIntroducesIt has paragraphs of every size
// around the end of a part.
func TestAParagraphStandsWithTheOneThatIntroducesIt(t *testing.T) {
	t.Parallel()

	for _, size := range []int{300, 1700, 9000, 14000} {
		var lines []review.Mention
		const paragraph = 4
		for number := 1; len(lines) < 6*promptBytes/size; number++ {
			line := review.Mention{Path: "docs/web.md", Line: number}
			if number%paragraph != 0 {
				line.Text = fmt.Sprintf("line %d", number) + strings.Repeat(" word", size/len(" word"))
			}
			lines = append(lines, line)
		}
		bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{OtherLines: lines})
		if err != nil || len(bundles) < 3 || len(review.Obstacles(bundles)) != 0 {
			t.Fatalf("%d: %d parts, %v, %v", size, len(bundles), review.Obstacles(bundles), err)
		}
		together := map[int]bool{}
		for _, bundle := range bundles[1:] {
			shown := map[int]bool{}
			for _, line := range bundle.Material.OtherLines {
				shown[line.Line] = true
				if line.More != (review.More{}) {
					t.Errorf("%d: line %d has a mark", size, line.Line)
				}
			}
			for number := range shown {
				first := number - number%paragraph
				isWhole := true
				for near := max(1, first-paragraph+1); near < first+paragraph; near++ {
					isWhole = isWhole && (shown[near] || near > len(lines))
				}
				together[first] = together[first] || isWhole
			}
		}
		for first := 0; first < len(lines); first += paragraph {
			if !together[first] {
				t.Errorf("%d: the paragraph at line %d does not stand with the one before", size, first+1)
			}
		}
	}
}

func TestTwoParagraphsThatFitNoPartSaySo(t *testing.T) {
	t.Parallel()

	lines := []review.Mention{{Path: "a.md", Line: 1, Text: strings.Repeat("web ", promptBytes/4-99)}, {Path: "a.md", Line: 2, Text: strings.Repeat("web ", 999)}, {Path: "a.md", Line: 3}, {Path: "a.md", Line: 4, Text: strings.Repeat("web ", promptBytes/4-99)}}
	bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{OtherLines: lines})
	if err != nil || len(bundles) != 3 || !bundles[2].Material.OtherLines[0].More.Above || lines[2].More.Above || !strings.Contains(bundles[2].Questions[0].Text, "go on beyond what is shown") {
		t.Errorf("%d parts, %v", len(bundles), err)
	}
}

// TestMarksNeverSendALineToAPerson has texts of many sizes just below the end of
// a part. The steps are shorter than a mark that more lines stand above or below.
func TestMarksNeverSendALineToAPerson(t *testing.T) {
	t.Parallel()

	const part, below, step = 2 * promptBytes, 120, 40
	line := func(number, size int) review.Mention {
		return review.Mention{Path: "a.md", Line: number, Text: strings.Repeat("w", size)}
	}
	heading := review.Mention{Path: "a.md", Line: 1, Text: "# Hold", Heading: true}
	for name, lines := range map[string]func(size int) []review.Mention{
		"after a long introduction": func(size int) []review.Mention {
			return []review.Mention{line(5, part/2), line(6, part/4), line(7, 0), line(8, size/2), line(9, size-size/2)}
		},
		"over three lines": func(size int) []review.Mention {
			return []review.Mention{line(5, size/3), line(6, size/3), line(7, size-2*(size/3)), line(8, part/4)}
		},
	} {
		for _, isTitled := range []bool{false, true} {
			for size := part - below; size <= part; size += step {
				given := lines(size)
				if isTitled {
					given = slices.Concat([]review.Mention{heading}, given)
				}
				bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{OtherLines: given})
				if err != nil || len(review.Obstacles(bundles)) != 0 {
					t.Fatalf("%s, %d bytes, heading %t: obstacles %v, %v", name, size, isTitled, review.Obstacles(bundles), err)
				}
				shown := map[int]bool{}
				for _, bundle := range bundles[1:] {
					for _, line := range bundle.Material.OtherLines {
						shown[line.Line] = true
					}
					if isTitled && bundle.Material.OtherLines[0].Line != heading.Line {
						t.Fatalf("%s, %d bytes: part %d has no heading", name, size, bundle.Part)
					}
				}
				if len(shown) != len(given) {
					t.Fatalf("%s, %d bytes, heading %t: %d lines of %d are shown", name, size, isTitled, len(shown), len(given))
				}
			}
		}
	}
}

func TestEveryPartHasTheHeadingAboveItsLines(t *testing.T) {
	t.Parallel()

	const perSection = 30
	text := strings.Repeat(" word", promptBytes/100/len(" word"))
	var lines []review.Mention
	for _, path := range []string{"docs/a.md", "docs/b.md", "docs/c.txt"} {
		for number := 1; number <= 300; number += 2 {
			line := review.Mention{Path: path, Line: number, Text: fmt.Sprintf("line %d of %s", number, path) + text}
			if number%perSection == 1 && path != "docs/c.txt" {
				line.Text, line.Heading = fmt.Sprintf("## heading %d of %s", number, path), true
			}
			lines = append(lines, line)
		}
	}
	bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{OtherLines: lines})
	if err != nil || len(bundles) < 4 || len(review.Obstacles(bundles)) != 0 {
		t.Fatalf("%d parts, %v, %v", len(bundles), review.Obstacles(bundles), err)
	}
	repeated := 0
	for _, bundle := range bundles[1:] {
		var heading review.Mention
		for index, line := range bundle.Material.OtherLines {
			if line.Heading {
				heading = line
			}
			want := line.Line - line.Line%perSection + 1
			if line.Path == "docs/c.txt" {
				if index == 0 && line.Heading {
					t.Errorf("part %d begins with a heading of another file", bundle.Part)
				}
				continue
			}
			if heading.Path != line.Path || heading.Line != want || line.More != (review.More{}) {
				t.Fatalf("part %d: line %d of %s stands below %+v, want line %d", bundle.Part, line.Line, line.Path, heading, want)
			}
		}
		repeated += len(bundle.Material.OtherLines)
	}
	if repeated <= len(lines) || repeated >= len(lines)+len(bundles) {
		t.Errorf("%d lines are shown, %d were given for %d parts", repeated, len(lines), len(bundles))
	}
}

func TestAHeadingInsideALongParagraphIsRepeated(t *testing.T) {
	t.Parallel()

	lines := []review.Mention{{Path: "a.md", Line: 7, Text: "# All", Heading: true}, {Path: "a.md", Line: 8, Text: strings.Repeat("w", 80<<10)}, {Path: "a.md", Line: 9, Text: "# Hold", Heading: true}, {Path: "a.md", Line: 10, Text: strings.Repeat("w", 80<<10)}, {Path: "a.md", Line: 11, Text: strings.Repeat("w", 80<<10)}}
	bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{OtherLines: lines})
	if err != nil || len(review.Obstacles(bundles)) != 0 {
		t.Fatal(err, review.Obstacles(bundles))
	}
	var got []string
	for _, bundle := range bundles[1:] {
		for _, line := range bundle.Material.OtherLines {
			got = append(got, fmt.Sprintf("%d:%d %t %t", bundle.Part, line.Line, line.More.Above, line.More.Below))
		}
	}
	want := []string{"2:7 false false", "2:8 false false", "2:9 false true", "3:9 false false", "3:10 false true", "4:9 false false", "4:11 true false"}
	if !slices.Equal(got, want) {
		t.Errorf("parts = %q, want %q", got, want)
	}
}

func TestEveryPartHasTheHeadingsOfAHigherLevel(t *testing.T) {
	t.Parallel()

	title := func(path string, number, level int) review.Mention {
		return review.Mention{Path: path, Line: number, Text: strings.Repeat("#", level) + " title", Heading: true, Level: level}
	}
	unknown := title("a.md", 21, 1)
	unknown.Level = 0
	long := func(path string, number int) review.Mention {
		return review.Mention{Path: path, Line: number, Text: strings.Repeat("w", 80<<10)}
	}
	lines := []review.Mention{
		title("a.md", 1, 1), title("a.md", 3, 2), title("a.md", 5, 3), long("a.md", 7), long("a.md", 9),
		title("a.md", 11, 3), long("a.md", 13), title("a.md", 15, 2), long("a.md", 17), long("a.md", 19),
		unknown, long("a.md", 23), long("a.md", 25), long("b.md", 1),
	}
	bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{OtherLines: lines})
	if err != nil || len(review.Obstacles(bundles)) != 0 {
		t.Fatal(err, review.Obstacles(bundles))
	}
	var got []string
	for _, bundle := range bundles[1:] {
		var headings []string
		for _, line := range bundle.Material.OtherLines {
			if line.Heading {
				headings = append(headings, strconv.Itoa(line.Line))
				continue
			}
			got = append(got, fmt.Sprintf("%s %s:%d", strings.Join(headings, " "), line.Path, line.Line))
		}
	}
	want := []string{"1 3 5 a.md:7", "1 3 5 a.md:9", "1 3 11 a.md:13", "1 15 a.md:17", "1 15 a.md:19", "21 a.md:23", "21 a.md:25", " b.md:1"}
	for index := range got {
		if index >= len(want) || !strings.HasPrefix(got[index], want[index]) {
			t.Fatalf("parts = %q, want %q", got, want)
		}
	}
	if len(got) != len(want) {
		t.Errorf("parts = %q, want %q", got, want)
	}
}

func TestTheHighestHeadingIsLeftOutFirst(t *testing.T) {
	t.Parallel()

	title := func(number, level, size int) review.Mention {
		return review.Mention{Path: "a.md", Line: number, Text: strings.Repeat("w", size), Heading: true, Level: level}
	}
	lines := []review.Mention{title(1, 1, 24<<10), title(3, 2, 100), {Path: "a.md", Line: 5, Text: strings.Repeat("w", 56<<10)}, {Path: "a.md", Line: 7, Text: strings.Repeat("w", 80<<10)}}
	bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{OtherLines: lines})
	if err != nil || len(bundles) != 3 || len(review.Obstacles(bundles)) != 0 {
		t.Fatalf("%d parts, %v, %v", len(bundles), review.Obstacles(bundles), err)
	}
	shown := bundles[2].Material.OtherLines
	if len(shown) != 2 || shown[0].Line != 3 || !shown[0].More.Above || shown[1].More.Above || lines[1].More.Above {
		t.Errorf("the last part has %d lines", len(shown))
	}
}

func TestAHeadingWithoutRoomIsMarked(t *testing.T) {
	t.Parallel()

	lines := []review.Mention{{Path: "a.md", Line: 1, Text: "# " + strings.Repeat("w", 50<<10), Heading: true}, {Path: "a.md", Line: 9, Text: strings.Repeat("w", 60<<10)}}
	bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{OtherLines: lines})
	if err != nil || len(bundles) != 3 || len(review.Obstacles(bundles)) != 0 {
		t.Fatalf("%d parts, %v, %v", len(bundles), review.Obstacles(bundles), err)
	}
	if shown := bundles[2].Material.OtherLines; len(shown) != 1 || !shown[0].More.Above || lines[1].More.Above {
		t.Errorf("the last part has %d lines", len(shown))
	}
}

func TestAFullPartFitsIntoATask(t *testing.T) {
	t.Parallel()

	lines := make([]review.Mention, 8000)
	for index := range lines {
		lines[index] = review.Mention{Path: "docs/web.md", Line: 2*index + 1, Text: "web is used here"}
	}
	updates := make([]facts.Update, 50)
	for index := range updates {
		updates[index] = facts.Update{Package: fmt.Sprintf("registry.example/acme/service-%d", index), OldVersion: "1.2.3", NewVersion: "1.2.4", Files: []string{fmt.Sprintf("deploy/service-%d.yaml", index)}}
	}
	bundles, err := review.NewBundles(facts.Snapshot{Updates: updates}, review.Material{OtherLines: lines})
	if err != nil {
		t.Fatal(err)
	}
	largest := 0
	for _, bundle := range bundles {
		for _, brief := range bundle.Briefs() {
			largest = max(largest, len(brief.Task(nil)))
		}
	}
	if limit := 100<<10 - review.MaxRefusalBytes; len(bundles) < 3 || largest > limit {
		t.Errorf("%d parts, the largest task has %d bytes, want at most %d", len(bundles), largest, limit)
	}
}
