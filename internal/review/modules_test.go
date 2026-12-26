package review_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

var untrustedText = regexp.MustCompile(`(?ms)^BEGIN UNTRUSTED (\S+)$.*?^END UNTRUSTED \S+$`)

func goModule(path string) facts.Update {
	return facts.Update{
		Datasource: facts.Go, Package: path, OldVersion: "v1.2.3", NewVersion: "v1.2.5", OldDigest: "h1:old", NewDigest: "h1:new", Files: []string{"go.mod", "go.sum"},
		Release: facts.Release{Newer: []facts.NewerTag{{Version: "v1.2.6"}}},
	}
}

// written returns what peephole itself wrote in each prompt, in lower case.
func written(t *testing.T, material review.Material, updates ...facts.Update) map[review.Question]string {
	t.Helper()
	bundle, err := newBundle(facts.Snapshot{Updates: updates}, material)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Questions) != len(review.Questions()) || len(bundle.Obstacles()) != 0 || bundle.QuestionsVersion != review.QuestionsVersion {
		t.Fatalf("%d prompts of version %d, obstacles %+v", len(bundle.Questions), bundle.QuestionsVersion, bundle.Obstacles())
	}
	own := map[review.Question]string{}
	for _, prompt := range bundle.Questions {
		own[prompt.Question] = strings.ToLower(untrustedText.ReplaceAllString(prompt.Text, ""))
	}
	return own
}

func TestPromptsAboutModulesSayNothingAboutImagesOrActions(t *testing.T) {
	t.Parallel()

	material := review.Material{
		ReleaseNotes: []review.ReleaseNote{{Package: "github.com/acme/lib", Version: "v1.2.5", URL: "https://example.com/v1.2.5", Text: "notes"}},
		Mentions:     []review.Mention{{Path: "main.go", Line: 3, Text: `import "github.com/acme/lib"`, More: review.More{Below: true}}},
		NotShown:     []review.NotShown{{Path: "lib.bin", Reason: "it is not text"}},
		Mounted:      []review.MountedFile{},
		Contents:     []review.Content{{Text: "module 1: code asked a database", Names: []string{hostile}, Total: 1}},
	}
	wanted := map[review.Question][]string{
		review.ShouldExist:     {"that the module proxy also lists", "these files name the module or"},
		review.Migrations:      {"everybody who uses the module", "only names a module and its version is", "no line of go.mod or go.sum is enough, and neither is a line that only imports a package"},
		review.BreakingChanges: {"uses the module?", "in the release notes of a module:", "a higher version of go", "shows how the module is used", "what code found about the updates, numbered as in the update:\n- module 1: code asked a database"},
		review.CompanionPins:   {"code has not searched for what an update of a go module leaves behind", "another module of the same project"},
	}
	for question, own := range written(t, material, goModule("github.com/acme/lib")) {
		for _, word := range []string{"image", "action", "registry", "digest", "container", "commit and", "its commit", "tag", "mounted", "distribution", "pypi", strings.ToLower(hostile)} {
			if strings.Contains(own, word) {
				t.Errorf("%s speaks of %q:\n%s", question, word, own)
			}
		}
		common := []string{
			"code has already checked the following about this update", "the public checksum database", "and the required checks of this commit passed.",
			"is expected to require checks that build and test it, so you are not asked whether it still compiles", "code does not know what those checks run", "except in go.sum. of go.sum only the lines of the module itself are shown", "at or near the path of the module",
		}
		for _, text := range append(common, wanted[question]...) {
			if !strings.Contains(own, text) {
				t.Errorf("%s does not say %q:\n%s", question, text, own)
			}
		}
	}
}

func TestPromptsAboutModulesBesideOtherUpdates(t *testing.T) {
	t.Parallel()

	image, action := facts.Update{Datasource: facts.Container, Package: "web"}, facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools"}
	const modules = "code has already checked the following about the go modules, so do not judge it: the version number is higher, go.mod changes"
	for name, test := range map[string]struct {
		updates []facts.Update
		want    []string
		never   []string
	}{
		"an image": {[]facts.Update{image, goModule("github.com/acme/lib")}, []string{
			"the registry served exactly the pinned content for the tag, the diff changes nothing but image tags and digests and the versions and hashes of go modules, and the required checks of this commit passed.",
			modules, "uses the image or the module?", "everybody who runs the image or uses the module.", "an image, its tag or its digest, or a module and its version is",
			"of go.sum only the lines of the module itself, and those that name the image, are shown", "for a module, the lines at or near its path", "that the registry or the module proxy also lists", "code has searched for images", "code has not searched for what an update of a go module",
		}, []string{"action", "about this update"}},
		"an action": {[]facts.Update{action, goModule("github.com/acme/lib")}, []string{
			"code has already checked the following about the actions,",
			"the diff changes nothing but commits and version comments of actions and the versions and hashes of go modules, its definition",
			modules, "uses the action or the module?", "everybody who runs the action or uses the module.", "code has searched for actions",
		}, []string{"image", "about this update"}},
		"both": {[]facts.Update{image, action, goModule("github.com/acme/lib")}, []string{
			"image tags and digests and the commits and version comments of actions and the versions and hashes of go modules, and the required checks",
			"about the actions,", modules, "uses the image or the module?",
		}, []string{"about this update"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			own := written(t, review.Material{}, test.updates...)
			var all strings.Builder
			for _, question := range review.Questions() {
				all.WriteString(own[question])
			}
			for _, text := range test.want {
				if !strings.Contains(all.String(), text) {
					t.Errorf("no prompt says %q:\n%s", text, own[review.BreakingChanges])
				}
			}
			for _, text := range test.never {
				if strings.Contains(all.String(), text) {
					t.Errorf("a prompt says %q", text)
				}
			}
			if strings.Count(own[review.ShouldExist], "and the required checks of this commit passed") != 1 {
				t.Errorf("the checks are not named once:\n%s", own[review.ShouldExist])
			}
		})
	}
}

func TestAModuleThatIsNotBuiltIsExplainedToTheReviewer(t *testing.T) {
	t.Parallel()

	const explained = "these only take part in choosing versions: module 2, module 3. go.sum has no hash of their content"
	updates := []facts.Update{goModule("github.com/acme/lib"), goModule("go.example.org/a"), goModule("go.example.org/b")}
	for question, own := range written(t, review.Material{Unbuilt: []int{2, 3}}, updates...) {
		if want := question != review.CompanionPins; strings.Contains(own, explained) != want || want && !strings.Contains(own, "that is not a gap") {
			t.Errorf("%s:\n%s", question, own)
		}
	}
	for question, own := range written(t, review.Material{}, updates...) {
		if strings.Contains(own, "take part in choosing versions") {
			t.Errorf("%s speaks of a module that is not built", question)
		}
	}
	bundle, err := newBundle(facts.Snapshot{Updates: updates}, review.Material{Unbuilt: []int{2, 3}})
	if err != nil || !strings.Contains(bundle.Questions[0].Text, "\nmodule 2: go go.example.org/a: v1.2.3 h1:old -> v1.2.5 h1:new in go.mod, go.sum\n") {
		t.Errorf("the update is not named as a module: %v", err)
	}
}
