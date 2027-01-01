package review_test

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

func lockedPackage() facts.Update {
	return facts.Update{
		Datasource: facts.PyPI, Package: "acme-example-glob", OldVersion: "3.4.0", NewVersion: "3.4.1", Files: []string{"uv.lock"},
		Release: facts.Release{Newer: []facts.NewerTag{{Version: "3.4.2"}}},
	}
}

func TestPromptsAboutPackagesSayNothingAboutOtherKinds(t *testing.T) {
	t.Parallel()

	material := review.Material{
		ReleaseNotes: []review.ReleaseNote{{Package: "acme-example-glob", Version: "3.4.1", URL: "https://example.com/3.4.1", Text: "notes"}},
		Mentions:     []review.Mention{{Path: "uv.lock", Line: 3, Text: `name = "acme-example-glob"`}},
		NotShown:     []review.NotShown{{Path: "glob.bin", Reason: "it is not text"}},
		Mounted:      []review.MountedFile{},
		Contents:     []review.Content{{Text: "package 1: code asked pypi.org", Names: []string{hostile}, Total: 1}},
	}
	wanted := map[review.Question][]string{
		review.ShouldExist:     {"that pypi.org also lists", "these files name the package or"},
		review.Migrations:      {"no line of uv.lock, pyproject.toml or a list of requirements for pip is enough", "everybody who uses the package", "only names a package and its version is"},
		review.BreakingChanges: {"uses the package?", "in the release notes of a package:", "a higher version of python", "what code found about the updates, numbered as in the update:\n- package 1: code asked pypi.org", "shows how the package is used"},
		review.CompanionPins:   {"code has not searched for what an update of a package leaves behind", "another package of the same project"},
	}
	for question, own := range written(t, material, lockedPackage()) {
		for _, word := range []string{"image", "action", "module", "tool", "registry", "digest", "container", "its commit", "go.sum", "mounted", "distribution", strings.ToLower(hostile)} {
			if strings.Contains(own, word) {
				t.Errorf("%s speaks of %q:\n%s", question, word, own)
			}
		}
		common := []string{
			"code has already checked the following about this update", "every file that it names for a new version is one that pypi.org states for exactly that release",
			", and the required checks of this commit passed. code has read none of the files.", "at or near the name of the package or its old version",
			"lines that have only such a name are not shown",
		}
		for _, text := range append(common, wanted[question]...) {
			if !strings.Contains(own, text) {
				t.Errorf("%s does not say %q:\n%s", question, text, own)
			}
		}
	}
}

func TestAReviewerAloneIsAskedAboutAPackage(t *testing.T) {
	t.Parallel()

	bundles, err := review.NewBundlesWithoutCode(facts.Snapshot{Updates: []facts.Update{lockedPackage()}}, review.Material{})
	if err != nil || len(bundles) != 1 {
		t.Fatalf("%d bundles, %v", len(bundles), err)
	}
	for _, prompt := range bundles[0].Questions {
		if strings.Contains(prompt.Text, "Code has") || !strings.Contains(prompt.Text, "\npackage 1: pypi acme-example-glob: 3.4.0  -> 3.4.1  in uv.lock\n") {
			t.Errorf("%s says what code checked, or does not list the package:\n%s", prompt.Question, prompt.Text)
		}
		if looked := strings.Contains(prompt.Text, "Look for another package of the same project"); looked != (prompt.Question == review.CompanionPins) {
			t.Errorf("%s says what to look for: %t", prompt.Question, looked)
		}
	}
}

// TestPromptsAboutPackagesBesideOtherUpdates checks that no sentence about
// another kind of update denies that uv.lock changed.
func TestPromptsAboutPackagesBesideOtherUpdates(t *testing.T) {
	t.Parallel()

	const (
		files    = " and the versions and files of packages of pypi.org"
		mentions = "for a package, the lines at or near its name or its old version are shown in the same way, also of uv.lock, although it changed."
	)
	image, action := facts.Update{Datasource: facts.Container, Package: "web"}, facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools"}
	for name, test := range map[string]struct {
		other facts.Update
		want  []string
	}{
		"an image":  {image, []string{"the diff changes nothing but image tags and digests" + files + ", and the required checks", mentions}},
		"an action": {action, []string{"about the actions,", "the diff changes nothing but commits and version comments of actions" + files + ", its definition", mentions}},
		"a module":  {goModule("github.com/acme/lib"), []string{"about the go modules,", mentions}},
		"a tool":    {toolVersion(), []string{"about the tools,", "for a tool, the lines at or near the name of its repository or its old version are shown in the same way."}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			own := written(t, review.Material{}, test.other, lockedPackage())[review.BreakingChanges]
			for _, text := range append(test.want, "about the packages,") {
				if !strings.Contains(own, text) {
					t.Errorf("it does not say %q:\n%s", text, own)
				}
			}
			if strings.Contains(own, "about this update") {
				t.Errorf("it speaks of one kind of update only:\n%s", own)
			}
		})
	}
}

// TestChangesOfAPreviewAreExcusedOnlyWhereNothingCanTurnItOn has code look for
// the setting, because reviewers were seen to miss a line that has it.
func TestChangesOfAPreviewAreExcusedOnlyWhereNothingCanTurnItOn(t *testing.T) {
	t.Parallel()

	const excuse = "this repository does not turn such features on"
	line := func(text string) review.Mention {
		return review.Mention{Path: "pyproject.toml", Line: 9, Text: text, Setting: true}
	}
	cut := line("depth = 3")
	cut.More.Within = true
	plain := []review.Mention{line("depth = 3")}
	for name, test := range map[string]struct {
		material review.Material
		excused  bool
	}{
		"no setting":                  {review.Material{Mentions: plain}, true},
		"no setting in several parts": {review.Material{Mentions: plain, OtherLines: plain, ReleaseNotes: releases(noteBytes*2, noteBytes*2)}, true},
		"a setting":                   {review.Material{Mentions: append(plain, line("preview = true"))}, false},
		"a command":                   {review.Material{Mentions: []review.Mention{line("glob --Experimental-links")}}, false},
		"a cut line":                  {review.Material{Mentions: []review.Mention{cut}}, false},
		"a line in another part":      {review.Material{Mentions: plain, OtherLines: []review.Mention{line("GLOB_UNSTABLE=1")}}, false},
		"a file not shown":            {review.Material{Mentions: plain, NotShown: []review.NotShown{{Path: "glob.bin", Reason: "it is not text"}}}, false},
		"lines missing":               {review.Material{Mentions: plain, Gaps: []review.Gap{{Section: review.MentionsSection, Reason: "too many"}}}, false},
	} {
		bundles, err := review.NewBundles(facts.Snapshot{Updates: []facts.Update{lockedPackage()}}, test.material)
		if err != nil {
			t.Fatal(err)
		}
		asked := 0
		for _, bundle := range bundles {
			for _, prompt := range bundle.Questions {
				if prompt.Question != review.BreakingChanges {
					continue
				}
				asked++
				if strings.Contains(prompt.Text, excuse) != test.excused {
					t.Errorf("%s: excused %t, want %t", name, !test.excused, test.excused)
				}
			}
		}
		if asked == 0 {
			t.Errorf("%s: nobody was asked", name)
		}
	}
}
