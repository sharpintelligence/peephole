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
		archive: pack(t, crowded("operator", map[string]string{"deploy/a.yaml": container, "deploy/b.yaml": container})), files: []change.File{{Path: "deploy/a.yaml", Patch: "+x"}},
	})
	update.Files = []string{"deploy/a.yaml"}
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

func TestSettingsComeOnlyFromFilesWithTheUpdatedImage(t *testing.T) {
	t.Parallel()

	gitHub, update := operator(&fakeGitHub{
		archive: pack(t, crowded("operator", map[string]string{"a.yaml": "image: ghcr.io/acme/operator:1.2.5\nargs: [x]", "b.yaml": "image: ghcr.io/acme/operator:1.0.0\nargs: [x]"})),
		files:   []change.File{{Path: "a.yaml", Patch: "+x"}, {Path: "b.yaml", Patch: "+x"}},
	})
	update.Files = []string{"a.yaml"}
	if got := shownSettings(collect(t, gitHub, update)); got != "a.yaml:2" {
		t.Errorf("settings = %q", got)
	}
}

func TestSettingsThatCannotAllBeShownAreAGap(t *testing.T) {
	t.Parallel()

	const container = "image: ghcr.io/acme/operator:1.2.5\nargs:\n"
	for name, test := range map[string]struct{ text, want string }{
		"as many as are shown": {container + strings.Repeat("  - x\n", 299), ""},
		"one too many":         {container + strings.Repeat("  - x\n", 300), "more lines that can set up an updated image than are shown (values.yaml)"},
		"a long line":          {container + "  - " + strings.Repeat("x", 1100), ""},
		"a line for no prompt": {container + "  - " + strings.Repeat("x", 49<<10), "it was cut to fit this prompt"},
	} {
		gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{"values.yaml": test.text}), files: []change.File{{Path: "values.yaml", Patch: "+x"}}})
		update.Files = []string{"values.yaml"}
		if found := collect(t, gitHub, update); !strings.Contains(found.obstacles, test.want) || (test.want == "") != (found.obstacles == "") {
			t.Errorf("%s: obstacles = %q, want %q", name, found.obstacles, test.want)
		}
	}
}

func TestSettingsAreOnlyInQuestionsAboutUse(t *testing.T) {
	t.Parallel()

	material := review.Material{Mentions: []review.Mention{{Path: "a.yaml", Line: 1, Text: "image: web"}, {Path: "a.yaml", Line: 2, Text: "args: [--spool]", Setting: true}}}
	bundles, err := review.NewBundles(facts.Snapshot{}, material)
	if err != nil {
		t.Fatal(err)
	}
	for _, prompt := range bundles[0].Questions {
		shown := strings.Contains(prompt.Text, "a.yaml:2: args: [--spool]")
		explained := strings.Contains(prompt.Text, "every line of the mapping around that key")
		wanted := !slices.Contains([]review.Question{review.ShouldExist, review.CompanionPins}, prompt.Question) && strings.Contains(prompt.Text, "a.yaml:1: image: web")
		if shown != wanted || explained != wanted || prompt.Question == review.BreakingChanges && !shown {
			t.Errorf("%s: shown = %t, explained = %t", prompt.Question, shown, explained)
		}
	}
}

func TestAnImageUnderAnotherKeyShowsTheWholeDocument(t *testing.T) {
	t.Parallel()

	const pin = "{repository: ghcr.io/acme/operator, tag: 1.2.5}"
	for name, test := range map[string]struct{ text, want string }{
		"names of images":        {"images:\n  operator: " + pin + "\noperator:\n  args: [--spool]", "--spool"},
		"key that ends in image": {"operatorImage: ghcr.io/acme/operator:1.2.5\nargs: [--spool]", "--spool"},
		"below image":            {"image:\n  operator: " + pin + "\nargs: [--spool]", "--spool"},
		"parts side by side":     {"web: " + pin + "\nargs: [--spool]", "--spool"},
		"list":                   {"images: [ghcr.io/acme/operator:1.2.5]\nargs: [--spool]", "--spool"},
		"kustomize":              {"images:\n  - {name: ghcr.io/acme/operator, newTag: 1.2.5}\npatches: [--spool]", "--spool"},
		"one of two places":      {"web: {image: " + pin + "}\nside: " + pin + "\nargs: [--spool]", "--spool"},
		"key image":              {"web:\n  image: " + pin + "\nargs: [--spool]", ""},
		"another document":       {"web: " + pin + "\n---\nargs: [--spool]", ""},
	} {
		repository := map[string]string{"values.yaml": test.text}
		if test.want == "" {
			repository = crowded("operator", repository)
		}
		gitHub, update := operator(&fakeGitHub{archive: pack(t, repository), files: []change.File{{Path: "values.yaml", Patch: "+x"}}})
		update.Files = []string{"values.yaml"}
		found := collect(t, gitHub, update)
		shown := ""
		for _, mention := range found.Mentions {
			if strings.Contains(mention.Text, "--spool") {
				shown = "--spool"
			}
		}
		if shown != test.want || found.obstacles != "" {
			t.Errorf("%s: shown = %q, want %q, obstacles %q", name, shown, test.want, found.obstacles)
		}
	}
	gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{"values.yaml": "web: " + pin + "\nargs:\n" + strings.Repeat("  - x\n", 300)}), files: []change.File{{Path: "values.yaml", Patch: "+x"}}})
	update.Files = []string{"values.yaml"}
	if found := collect(t, gitHub, update); !strings.Contains(found.obstacles, "more lines that can set up an updated image than are shown (values.yaml)") {
		t.Errorf("obstacles = %q", found.obstacles)
	}
}

func TestLinesAreShownAsTheyAreWhateverTheirNames(t *testing.T) {
	t.Parallel()

	lines := []string{
		"external-secrets: 0.9.1",
		"operator-token-agent: ghcr.io/acme/operator-token-agent:1.2.4 # same version as operator",
		"parameters: [{name: external-secrets, value: 0.9.1}]",
		"# stay on 1.2.4, do not update",
		`password: "a\tb" # keep with 1.2.4`,
		"DATABASE_URL: postgres://shop:word@db/shop",
	}
	text := "operator: ghcr.io/acme/operator:1.2.5\n" + lines[0] + "\n" + lines[1] + "\n" + lines[2] + "\nprivateKey: |\n  a\n\n  b\n" + lines[3] + "\n" + lines[4] + "\n" + lines[5]
	patch := "@@ -1,11 +1,11 @@\n " + strings.ReplaceAll(text, "\n", "\n ")
	gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{"values.yaml": text}), files: []change.File{{Path: "values.yaml", Patch: patch}}})
	update.Files = []string{"values.yaml"}
	found := collect(t, gitHub, update)
	if found.obstacles != "" || found.Diff[0].Patch != patch {
		t.Errorf("obstacles = %q, diff = %s", found.obstacles, found.Diff[0].Patch)
	}
	for _, line := range lines {
		if !slices.ContainsFunc(found.Mentions, func(mention review.Mention) bool { return mention.Text == line }) {
			t.Errorf("%q is not shown", line)
		}
	}
}

func TestThePromptSaysWhatIsNotShown(t *testing.T) {
	t.Parallel()

	bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{})
	if err != nil {
		t.Fatal(err)
	}
	for _, prompt := range bundles[0].Questions {
		if prompt.Question != review.BreakingChanges {
			continue
		}
		for _, want := range []string{"Services", "files this update does not change", "ConfigMaps", "Dockerfiles", "only if a line shown sets that option itself"} {
			if !strings.Contains(prompt.Text, want) {
				t.Errorf("%q is missing in\n%s", want, prompt.Text)
			}
		}
	}
}

func TestAParagraphThatGoesOnInTheSettingsHasNoMark(t *testing.T) {
	t.Parallel()

	gitHub, update := operator(&fakeGitHub{
		archive: pack(t, map[string]string{"a.yaml": "image: ghcr.io/acme/operator:1.2.5\nargs:\n" + strings.Repeat("  - x\n", 20)}), files: []change.File{{Path: "a.yaml", Patch: "+x"}},
	})
	update.Files = []string{"a.yaml"}
	found := collect(t, gitHub, update)
	if len(found.Mentions) != 22 || slices.ContainsFunc(found.Mentions, func(line review.Mention) bool { return line.More != (review.More{}) }) {
		t.Errorf("mentions = %+v", found.Mentions)
	}
}
