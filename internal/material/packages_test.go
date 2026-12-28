package material_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/pypi/pypitest"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const globPackage = "acme-example-glob"

func locked(name, from, to string) facts.Update {
	return facts.Update{Datasource: facts.PyPI, Package: name, OldVersion: from, NewVersion: to, NewDigest: "sha256:named", Files: []string{"uv.lock"}, Release: facts.Release{Availability: facts.Available, RepositoryID: publisherNumber}}
}

func TestNotesOfAPackageComeFromTheRepositoryThePolicyNames(t *testing.T) {
	t.Parallel()

	everywhere := released("v3.4.0", "v3.4.1", "v3.4.2", "v3.5.0", "v3.5", "v3.5.0.1", "3.4.1", "named-3.4.1", "named-3.4.2", "other/v3.4.1")
	for name, test := range map[string]struct {
		update facts.Update
		want   string
	}{
		"every release after the old one":   {locked(globPackage, "3.4.0", "3.4.2"), "v3.4.2 v3.4.1"},
		"under tags the policy gives":       {locked("acme-example-named", "3.4.0", "3.4.2"), "named-3.4.2 named-3.4.1"},
		"a version of four numbers":         {locked(globPackage, "3.5.0", "3.5.0.1"), "v3.5.0.1"},
		"a later release is no part of it":  {locked(globPackage, "3.4.0", "3.4.1"), "v3.4.1"},
		"a longer version is no part of it": {locked(globPackage, "3.4.2", "3.5"), "v3.5"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub := &fakeGitHub{releases: everywhere}
			found := collect(t, gitHub, test.update)
			if found.obstacles != "" || versionsOf(found.ReleaseNotes) != test.want || !slices.Equal(gitHub.asked, []string{"acme/lib"}) {
				t.Errorf("notes of %q, obstacles %q, asked about %q", versionsOf(found.ReleaseNotes), found.obstacles, gitHub.asked)
			}
		})
	}
}

func TestNotesOfAPackageThatCannotBeComplete(t *testing.T) {
	t.Parallel()

	const noRelease = "no release for the new version"
	good := released("v3.4.0", "v3.4.1", "v3.4.2")
	glob := func(from, to string) facts.Update { return locked(globPackage, from, to) }
	for name, test := range map[string]struct {
		update facts.Update
		gitHub *fakeGitHub
		want   string
		asked  bool
	}{
		"no entry":                          {locked("acme-example-match", "3.4.0", "3.4.1"), &fakeGitHub{releases: good}, "package_sources names no repository for the package", false},
		"tags without releases":             {glob("3.4.0", "3.4.1"), &fakeGitHub{extra: []string{"acme/lib@v3.4.1"}}, noRelease, true},
		"one without a release":             {glob("3.4.0", "3.4.2"), &fakeGitHub{releases: released("v3.4.2"), extra: []string{"acme/lib@v3.4.1"}}, "has a tag and no release (acme-example-glob 3.4.1)", true},
		"other tags":                        {glob("3.4.0", "3.4.1"), &fakeGitHub{releases: released("3.4.1", "glob-v3.4.1")}, noRelease, true},
		"only a longer version is released": {glob("1.9", "2.0"), &fakeGitHub{releases: released("v2.0.1")}, noRelease, true},
		"only 2.0.0 is released":            {glob("1.9", "2.0"), &fakeGitHub{releases: released("v2.0.0")}, noRelease, true},
		"the version has zeros in its tag":  {glob("2026.1.1", "2026.2.3"), &fakeGitHub{releases: released("v2026.02.03")}, noRelease, true},
		"a post-release":                    {glob("3.4.0", "3.4.1.post1"), &fakeGitHub{releases: good}, "is not plain numbers such as 1.2.3", true},
		"an old pre-release":                {glob("3.4.0rc1", "3.4.1"), &fakeGitHub{releases: good}, "is not plain numbers such as 1.2.3", true},
		"renamed":                           {glob("3.4.0", "3.4.1"), &fakeGitHub{releases: good, renamed: map[string]string{"acme/lib": "later/lib"}}, "the repository of the package has another name today", true},
		"private":                           {glob("3.4.0", "3.4.1"), &fakeGitHub{releases: good, private: map[string]bool{"acme/lib": true}}, "the repository of the package is not public", true},
		"gone":                              {glob("3.4.0", "3.4.1"), &fakeGitHub{failures: map[string]error{"public": fmt.Errorf("gone: %w", github.ErrNotFound)}}, "the repository of the package is not public", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			found := collect(t, test.gitHub, test.update)
			if !strings.Contains(found.obstacles, test.want) || strings.Contains(found.obstacles, "image") || strings.Contains(found.obstacles, "module") {
				t.Errorf("obstacles = %q, want %q", found.obstacles, test.want)
			}
			if last := found.decision.Reasons[len(found.decision.Reasons)-1]; last.Code != policy.ReviewImpossible || last.Outcome != policy.NeedsPerson {
				t.Errorf("reason = %+v", last)
			}
			if asked := len(test.gitHub.asked) > 0; asked != test.asked {
				t.Errorf("GitHub was asked about %q", test.gitHub.asked)
			}
		})
	}
}

func TestNotesOfAPackageAreReadOnlyFromGitHubItself(t *testing.T) {
	t.Parallel()

	gitHub, reviews := &fakeGitHub{releases: released("v3.4.1")}, &fakeStore{state: missing}
	desk := newDesk(t, gitHub, reviews)
	desk.GitHubCom = false
	updates := []facts.Update{locked(globPackage, "3.4.0", "3.4.1")}
	decision, err := desk.Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: updates, Advisories: plainScan(updates)})
	if err != nil {
		t.Fatal(err)
	}
	if len(reviews.obstacles) != 1 || !strings.Contains(reviews.obstacles[0].Detail, "a package are read only from github.com itself") || decision.Outcome != policy.NeedsPerson || len(gitHub.asked) != 0 {
		t.Errorf("obstacles %+v, outcome %q, asked about %q", reviews.obstacles, decision.Outcome, gitHub.asked)
	}
}

func shownIn(found review.Material, path string) []string {
	var lines []string
	for _, line := range slices.Concat(found.Mentions, found.OtherLines) {
		if line.Path == path {
			lines = append(lines, line.Text)
		}
	}
	return lines
}

// TestALongLockFileIsSearchedLikeAnyOtherFile has a lock file of a usual
// length, in which nearly every line has a version or a hash.
func TestALongLockFileIsSearchedLikeAnyOtherFile(t *testing.T) {
	t.Parallel()

	const uploaded = "2026-03-01T09:30:15.123456Z"
	packages := []pypitest.Package{{Name: globPackage, Version: "3.4.1", Files: []pypitest.File{pypitest.Wheel(globPackage, "3.4.1", uploaded)}}}
	for index := range 200 {
		name := fmt.Sprintf("other-%d", index)
		packages = append(packages, pypitest.Package{Name: name, Version: "1.0.0", Files: []pypitest.File{pypitest.Source(name, "1.0.0", uploaded), pypitest.Wheel(name, "1.0.0", uploaded)}})
	}
	files := map[string]string{"uv.lock": pypitest.LockText([]string{globPackage}, packages...)}
	gitHub := func() *fakeGitHub {
		return &fakeGitHub{archive: pack(t, files), files: []change.File{{Path: "uv.lock", Patch: "+x"}}, releases: released("v3.4.1", "v1.2.5")}
	}
	found := collect(t, gitHub(), locked(globPackage, "3.4.0", "3.4.1"))
	shown := shownIn(found.Material, "uv.lock")
	if found.obstacles != "" || !slices.Contains(shown, `name = "acme-example-glob"`) || !slices.Contains(shown, `version = "3.4.1"`) || len(shown) > 60 {
		t.Errorf("obstacles %q, %d lines shown: %q", found.obstacles, len(shown), shown)
	}
	elsewhere := locked(globPackage, "3.4.0", "3.4.1")
	elsewhere.Files = []string{"services/api/uv.lock"}
	for name, update := range map[string]facts.Update{"a module": lib("github.com/acme/lib", "v1.2.4", "v1.2.5"), "a package of another lock file": elsewhere} {
		if found := collect(t, gitHub(), update); !strings.Contains(found.obstacles, "more lines than are shown (uv.lock)") {
			t.Errorf("%s: obstacles %q", name, found.obstacles)
		}
	}
}

func TestCodeThatImportsAPackageIsShown(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		"src/main.py":       "import os\n\nfrom acme_example_glob import glob\n",
		"src/names.py":      "HELD = 'Acme.Example.Glob'\n",
		"mixed/one.txt":     "Acme_Example-Glob>=3\n",
		"mixed/two.txt":     "acme.example__glob<4\n",
		"uv.lock":           "version = 1\n",
		"notes.txt":         "see ./docs for more\n",
		"docs/other.md":     "acme-example-globes are something else, and so is acme_example.\n",
		"docs/unrelated.md": "nothing\n",
	}
	found := collect(t, &fakeGitHub{archive: pack(t, files), files: []change.File{{Path: "uv.lock", Patch: "+x"}}, releases: released("v3.4.1")}, locked(globPackage, "3.4.0", "3.4.1"))
	for path, want := range map[string]bool{"src/main.py": true, "src/names.py": true, "mixed/one.txt": true, "mixed/two.txt": true, "notes.txt": false, "docs/unrelated.md": false} {
		if shown := shownIn(found.Material, path); (len(shown) > 0) != want {
			t.Errorf("%s: shown %q", path, shown)
		}
	}
	if found.obstacles != "" {
		t.Errorf("obstacles %q", found.obstacles)
	}
}

// TestNotesAreReadOnlyFromTheRepositoryTheFactsAreAbout has the facts and the
// desk ask GitHub at two moments, between which the name can change hands.
func TestNotesAreReadOnlyFromTheRepositoryTheFactsAreAbout(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		facts, today int64
		read         bool
	}{
		"the same":                      {7, 7, true},
		"another by now":                {7, 8, false},
		"none when the facts were made": {0, 8, false},
	} {
		for _, update := range []facts.Update{locked(globPackage, "3.4.0", "3.4.1"), lib("github.com/acme/lib", "v3.4.0", "v3.4.1")} {
			t.Run(name+", "+update.Package, func(t *testing.T) {
				t.Parallel()

				update.Release.RepositoryID = test.facts
				gitHub, reviews := &fakeGitHub{releases: released("v3.4.1"), number: test.today}, &fakeStore{state: missing}
				updates := []facts.Update{update}
				decision, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: updates, Advisories: plainScan(updates)})
				if (err == nil) != test.read || (len(reviews.added) == 1) != test.read || (len(gitHub.reads) > 0) != test.read || len(reviews.obstacles) != 0 || decision.Outcome == policy.Merge {
					t.Errorf("error %v, %d reviews, read %q, obstacles %+v, decision %+v", err, len(reviews.added), gitHub.reads, reviews.obstacles, decision)
				}
			})
		}
	}
}
