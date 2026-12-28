package review_test

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	toolIsExplained = "an update that is listed as a tool is the version of a program that a workflow of this repository passes to an action as an input."
	toolIsChecked   = "the repository of the tool has a published release with exactly the tag that the update names, and the commit of that tag and the name, size and checksum of every file of the release are what peephole saw when it first looked at the release"
	toolIsNotRead   = "code has not checked that the action downloads this release, or which of its files, and it has read none of the files."
	toolAdvisories  = "and github's global advisory database only if what it found about the tool names the packages it searched for; a repository that publishes none says nothing about the tool, and neither does a package without an entry."
)

func toolVersion() facts.Update {
	return facts.Update{
		Datasource: facts.GitHubReleases, Package: "acme/tool", OldVersion: "v1.2.3", NewVersion: "v1.2.4", Files: []string{".github/workflows/release.yml"},
		Uses:    []facts.ActionUse{{Path: ".github/workflows/release.yml", Line: 9}, {Path: ".github/workflows/release.yml", Line: 20}},
		Tool:    &facts.ToolInput{Action: "acme/setup-tool", Input: "tool-version", ReleaseTag: "cli/v" + facts.VersionMark},
		Release: facts.Release{Newer: []facts.NewerTag{{Version: "cli/v1.2.5"}}},
	}
}

func toolMaterial() review.Material {
	return review.Material{
		ReleaseNotes: []review.ReleaseNote{{Package: "acme/tool", Version: "cli/v1.2.4", URL: "https://example.com/v1.2.4", Text: "notes"}},
		Mentions:     []review.Mention{{Path: ".github/workflows/release.yml", Line: 9, Text: "tool-version: v1.2.4", Setting: true}},
		NotShown:     []review.NotShown{{Path: "tool.bin", Reason: "it is not text"}},
		Contents:     []review.Content{{Text: "tool 1: its version is passed to an action as an input in 2 places here", Names: []string{hostile}, Total: 2}},
	}
}

// TestPromptsAboutAToolSayWhatWasComparedAndWhatWasNot reads what peephole
// itself wrote about an update that is nothing but the version of a tool.
func TestPromptsAboutAToolSayWhatWasComparedAndWhatWasNot(t *testing.T) {
	t.Parallel()

	wanted := map[review.Question][]string{
		review.ShouldExist:     {"that the repository of the tool also lists", "these files name the tool or"},
		review.Migrations:      {"everybody who runs the tool", "only names a tool and its version is"},
		review.BreakingChanges: {"uses the tool?", "in the release notes of a tool:", "what code found about a tool says nothing about what its program does", "what code found about the updates, numbered as in the update", "shows how the tool is used"},
		review.CompanionPins:   {"code has not searched for what a new version of a tool leaves behind", "a file of a version manager"},
	}
	for question, own := range written(t, toolMaterial(), toolVersion()) {
		for _, word := range []string{"image", "module", "registry", "digest", "its commit", "go.sum", "mounted", "distribution", "pinned content", strings.ToLower(hostile)} {
			if strings.Contains(own, word) {
				t.Errorf("%s speaks of %q:\n%s", question, word, own)
			}
		}
		common := []string{
			toolIsExplained, "code has already checked the following about this update", "the diff changes nothing for it but that version", toolIsChecked,
			", and the required checks of this commit passed.", toolIsNotRead, toolAdvisories, "at or near the name of the tool's repository or its old version",
		}
		for _, text := range append(common, wanted[question]...) {
			if !strings.Contains(own, text) {
				t.Errorf("%s does not say %q:\n%s", question, text, own)
			}
		}
		if strings.Count(own, "the required checks of this commit passed") != 1 {
			t.Errorf("%s does not say once that the checks passed:\n%s", question, own)
		}
		settings := strings.Contains(own, "of a workflow with an action that gets the version of the updated tool, these lines are shown as well: every step that uses it")
		if settings != (question == review.Migrations || question == review.BreakingChanges) {
			t.Errorf("%s: the steps are explained: %t\n%s", question, settings, own)
		}
	}
}

func TestAToolIsListedWithItsInputAndItsPlaces(t *testing.T) {
	t.Parallel()

	bundle, err := newBundle(facts.Snapshot{Title: "Update dependency acme/tool to v1.2.4", Updates: []facts.Update{toolVersion()}}, toolMaterial())
	if err != nil {
		t.Fatal(err)
	}
	const listed = "tool 1: github-releases acme/tool: v1.2.3  -> v1.2.4  in .github/workflows/release.yml, as the input tool-version of the action acme/setup-tool at .github/workflows/release.yml:9, .github/workflows/release.yml:20; its release has the tag cli/v1.2.4\n"
	for _, prompt := range bundle.Questions {
		if !strings.Contains(prompt.Text, listed) {
			t.Errorf("%s does not list the tool:\n%s", prompt.Question, prompt.Text)
		}
	}
	if text := bundle.Questions[0].Text; !strings.Contains(text, "\ntool 1: cli/v1.2.5\n") {
		t.Errorf("the newer release is not named:\n%s", text)
	}
}

func TestPromptsAboutAToolBesideOtherUpdates(t *testing.T) {
	t.Parallel()

	image := facts.Update{Datasource: facts.Container, Package: "web", Files: []string{"deploy/web.yaml"}}
	action := facts.Update{Datasource: facts.GitHubActions, Package: "acme/setup-tool", Files: []string{".github/workflows/release.yml"}}
	for name, test := range map[string]struct {
		others []facts.Update
		says   []string
	}{
		"an image": {[]facts.Update{image}, []string{
			"the diff changes nothing but image tags and digests and the versions of tools in inputs of actions, and the required checks of this commit passed.",
			"for a tool, the lines at or near the name of its repository or its old version are shown in the same way.", "the image or the tool",
		}},
		"an action": {[]facts.Update{action}, []string{
			"code has already checked the following about the actions, so do not judge it",
			"the diff changes nothing but commits and version comments of actions and the versions of tools in inputs of actions, ",
			"for a tool, the lines at or near the name of its repository or its old version are shown in the same way.", "the action or the tool",
		}},
		"a module": {[]facts.Update{goModule("github.com/acme/lib")}, []string{
			"code has already checked the following about the go modules, so do not judge it",
			"most of them are imports. for a tool, the lines at or near the name of its repository or its old version are shown in the same way.", "the module or the tool",
		}},
		"all of them": {[]facts.Update{image, action, goModule("github.com/acme/lib")}, []string{
			"the diff changes nothing but image tags and digests and the commits and version comments of actions and the versions and hashes of go modules and the versions of tools in inputs of actions, and the required checks of this commit passed.",
			"the image or the module or the tool",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for question, own := range written(t, toolMaterial(), append(test.others, toolVersion())...) {
				for _, text := range append(test.says, toolIsExplained, "code has already checked the following about the tools, so do not judge it", toolIsChecked+".", toolIsNotRead) {
					if !strings.Contains(own, text) {
						t.Errorf("%s does not say %q:\n%s", question, text, own)
					}
				}
				if strings.Count(own, "the required checks of this commit passed") != 1 || strings.Contains(own, "about this update") {
					t.Errorf("%s says how often that the checks passed, or speaks of one update:\n%s", question, own)
				}
			}
		})
	}
}

// TestAReviewerAloneIsToldWhatAToolIs leaves out what code checked, as a
// replay without code does, and still says what kind of update this is.
func TestAReviewerAloneIsToldWhatAToolIs(t *testing.T) {
	t.Parallel()

	bundles, err := review.NewBundlesWithoutCode(facts.Snapshot{Updates: []facts.Update{toolVersion()}}, toolMaterial())
	if err != nil || len(bundles) != 1 {
		t.Fatalf("%d bundles, %v", len(bundles), err)
	}
	for _, prompt := range bundles[0].Questions {
		own := strings.ToLower(untrustedText.ReplaceAllString(prompt.Text, ""))
		if !strings.Contains(own, toolIsExplained) || strings.Contains(own, "code has already checked") || strings.Contains(own, toolIsNotRead) {
			t.Errorf("%s:\n%s", prompt.Question, own)
		}
		if prompt.Question == review.CompanionPins && !strings.Contains(own, "look for the same tool at its old version in another step, a script, a dockerfile or a file of a version manager, or a checksum that belongs to its old version, and for what only a reader can see") {
			t.Errorf("the reviewer is not told what to look for:\n%s", own)
		}
	}
}
