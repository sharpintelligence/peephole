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
		review.Migrations:      {"everybody who uses the package", "only names a package and its version is"},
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
