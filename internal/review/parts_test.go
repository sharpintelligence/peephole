package review_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	mostParts   = 4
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
			said := strings.Contains(prompt.Text, fmt.Sprintf("this question is asked 2 times, each time with the notes of other releases, and code combines the answers. This is part %d of 2.", bundle.Part))
			if said != (prompt.Question != review.CompanionPins) || strings.Contains(prompt.Text, "the notes of every one of those versions") {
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

	most := slices.Repeat([]int{noteBytes * 2}, mostParts)
	if bundles := bundlesFor(t, releases(most...)); len(bundles) != mostParts || len(review.Obstacles(bundles)) != 0 {
		t.Errorf("%d parts, obstacles %v", len(bundles), review.Obstacles(bundles))
	}
	bundles := bundlesFor(t, releases(append(most, noteBytes*2)...))
	want := []review.Obstacle{{Kind: review.IncompleteMaterial, Detail: "the release notes: they are too long to be asked about in parts"}}
	if len(bundles) != mostParts || !slices.Equal(review.Obstacles(bundles), want) {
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
