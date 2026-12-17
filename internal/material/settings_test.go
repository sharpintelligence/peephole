package material_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

func shownSettings(found result) string {
	var lines []string
	for _, mention := range found.Mentions {
		if mention.Setting {
			lines = append(lines, fmt.Sprintf("%s:%d", mention.Path, mention.Line))
		}
	}
	return strings.Join(lines, " ")
}

func TestSettingsOfAnUpdatedContainerAreShown(t *testing.T) {
	t.Parallel()

	const container = "containers:\n  - name: web\n    image: ghcr.io/acme/operator:1.2.5\n    args:\n\n      - --listen # here\n    ports: [80]\n  - name: side\n    args: [x]\n"
	gitHub, update := operator(&fakeGitHub{
		archive: pack(t, map[string]string{"deploy/a.yaml": container, "deploy/b.yaml": container}), files: []change.File{{Path: "deploy/a.yaml", Patch: "+x"}},
	})
	found := collect(t, gitHub, update)
	if got, want := shownSettings(found), "deploy/a.yaml:2 deploy/a.yaml:4 deploy/a.yaml:7"; got != want || found.obstacles != "" {
		t.Errorf("settings = %q, want %q, obstacles %q", got, want, found.obstacles)
	}
	var lines []int
	for _, mention := range found.Mentions {
		if mention.Path == "deploy/a.yaml" {
			lines = append(lines, mention.Line)
		}
	}
	if want := []int{2, 3, 4, 6, 7}; !slices.Equal(lines, want) {
		t.Errorf("lines = %v, want %v", lines, want)
	}
}

func TestSettingsThatCannotAllBeShownAreAGap(t *testing.T) {
	t.Parallel()

	const container = "image: ghcr.io/acme/operator:1.2.5\nargs:\n"
	for name, test := range map[string]struct{ text, want string }{
		"as many as are shown": {container + strings.Repeat("  - x\n", 299), ""},
		"one too many":         {container + strings.Repeat("  - x\n", 300), "has more settings than are shown (values.yaml)"},
		"a line that is cut":   {container + "  - " + strings.Repeat("x", 1100), "a line that has to be read is cut (values.yaml)"},
	} {
		gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{"values.yaml": test.text}), files: []change.File{{Path: "values.yaml", Patch: "+x"}}})
		if found := collect(t, gitHub, update); !strings.Contains(found.obstacles, test.want) || (test.want == "") != (found.obstacles == "") {
			t.Errorf("%s: obstacles = %q, want %q", name, found.obstacles, test.want)
		}
	}
}

func TestSettingsAreOnlyInQuestionsAboutUse(t *testing.T) {
	t.Parallel()

	material := review.Material{Mentions: []review.Mention{{Path: "a.yaml", Line: 1, Text: "image: web"}, {Path: "a.yaml", Line: 2, Text: "args: [--spool]", Setting: true}}}
	bundle, err := review.NewBundle(facts.Snapshot{}, material)
	if err != nil {
		t.Fatal(err)
	}
	for _, prompt := range bundle.Questions {
		shown := strings.Contains(prompt.Text, "a.yaml:2: args: [--spool]")
		explained := strings.Contains(prompt.Text, "every line of a container that runs the image")
		wanted := !slices.Contains([]review.Question{review.ShouldExist, review.CompanionPins}, prompt.Question) && strings.Contains(prompt.Text, "a.yaml:1: image: web")
		if shown != wanted || explained != wanted || prompt.Question == review.BreakingChanges && !shown {
			t.Errorf("%s: shown = %t, explained = %t", prompt.Question, shown, explained)
		}
	}
}
