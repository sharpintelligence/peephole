package controller_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/pypi"
	"github.com/sharpintelligence/peephole/internal/pypi/pypitest"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	lockPolicy = policyText + `
  - {name: python packages, repositories: [acme/shop], datasources: [pypi], packages: ["**"], paths: ["**/uv.lock"], kinds: [patch], soak: 7d}
`
	lockedGlob   = "acme-example-glob"
	lockedMatch  = "acme-example-match"
	longAgo      = "2026-01-10T08:00:00.000000Z"
	globUploaded = "2026-03-01T09:30:15.123456Z"
	globPage     = "/pypi/acme-example-glob/3.4.1/json"
)

// lockOf writes a lock file in which the project names one package, and that
// one depends on another, whose version is given.
func lockOf(glob pypitest.Package) string {
	match := pypitest.Package{Name: lockedMatch, Version: "1.0.0", Files: []pypitest.File{pypitest.Wheel(lockedMatch, "1.0.0", longAgo)}, Requires: []string{lockedGlob}}
	return pypitest.LockText([]string{lockedMatch}, glob, match)
}

func globAt(release, uploaded string) pypitest.Package {
	return pypitest.Package{Name: lockedGlob, Version: release, Files: []pypitest.File{pypitest.Source(lockedGlob, release, uploaded), pypitest.Wheel(lockedGlob, release, uploaded)}}
}

// withLock has a pull request that moves one package in uv.lock to a release
// that pypi.org received long ago, and an index that has it.
func withLock(t *testing.T, rules string) (*fixture, *pypitest.Index) {
	t.Helper()
	f := newFixture(t)
	parsed, err := policy.Parse([]byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	index := pypitest.New(t)
	before, after := globAt("3.4.0", longAgo), globAt("3.4.1", globUploaded)
	index.Publish(lockedGlob, "3.4.0", pypitest.Release{Files: before.Files})
	index.Publish(lockedGlob, "3.4.1", pypitest.Release{Files: after.Files})
	client := pypi.NewClient(index.Client())
	f.options.Policy = parsed
	f.askIndex(index)
	f.options.Enrichers = []controller.Enricher{&pypi.Enricher{Client: client, Now: time.Now}}
	f.gitHub.pulls[0].Title = "Lock file maintenance"
	f.gitHub.comparison.Files = []change.File{{Path: "uv.lock", SHA: head + " uv.lock", Status: "modified"}}
	f.gitHub.contents = map[string]string{"fork uv.lock": lockOf(before), head + " uv.lock": lockOf(after)}
	return f, index
}

// askIndex forgets what the index answered before.
func (f *fixture) askIndex(index *pypitest.Index) {
	f.options.Releases = upstream.New(index.Client(), upstream.DockerHub, time.Now).WithPackages(pypi.NewClient(index.Client()))
}

// relock has the lock file name only some files of the new release.
func (f *fixture) relock(files ...pypitest.File) {
	f.gitHub.contents[head+" uv.lock"] = lockOf(pypitest.Package{Name: lockedGlob, Version: "3.4.1", Files: files})
}

func TestALockFileUpdateIsApprovedByTheCode(t *testing.T) {
	t.Parallel()

	f, index := withLock(t, lockPolicy)
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.latest(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
		t.Errorf("decision = %+v", got)
	}
	text := f.gitHub.comments[firstComment]
	for _, want := range []string{
		"- `acme-example-glob` `3.4.0` to `3.4.1` (pypi, patch, uploaded 2026-03-01, only other packages name it)\n",
		"**What pypi.org lists as known vulnerabilities**",
		"- 1 with no known vulnerability before or after\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the comment lacks %q: %s", want, text)
		}
	}
	asked := index.Requests()
	slices.Sort(asked)
	if want := []string{"/pypi/acme-example-glob/3.4.0/json", globPage, globPage, "/simple/acme-example-glob/"}; !slices.Equal(asked, want) {
		t.Errorf("pypi.org was asked for %v, want %v", asked, want)
	}
}

// TestAProjectThatAsksForTheNewVersion needs a rule for both files, like any
// update that changes two.
func TestAProjectThatAsksForTheNewVersion(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		paths   string
		outcome policy.Outcome
		codes   string
	}{
		"a rule for both files":         {`["**/uv.lock", "**/pyproject.toml"]`, policy.Merge, "verdict-missing"},
		"a rule for the lock file only": {`["**/uv.lock"]`, policy.NeedsPerson, "not-allowed verdict-missing"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, _ := withLock(t, strings.Replace(lockPolicy, `["**/uv.lock"]`, test.paths, 1))
			f.gitHub.comparison.Files = append(f.gitHub.comparison.Files, change.File{Path: "pyproject.toml", SHA: head + " pyproject.toml", Status: "modified"})
			f.gitHub.pulls[0].ChangedFiles = 2
			for commit, release := range map[string]string{"fork": "3.4.0", head: "3.4.1"} {
				f.gitHub.contents[commit+" pyproject.toml"] = "[project]\ndependencies = [\n    \"acme-example-glob>=" + release + "\",\n]\n"
				f.gitHub.contents[commit+" uv.lock"] += "\n[package.metadata]\nrequires-dist = [{ name = \"acme-example-glob\", specifier = \">=" + release + "\" }]\n"
			}
			if err := controller.New(f.options).Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := f.latest(t); got.codeOutcome != test.outcome || got.codes != test.codes {
				t.Errorf("decision = %+v, want %s because of %s", got, test.outcome, test.codes)
			}
		})
	}
}

func TestLockFileChangesThatAreNotApproved(t *testing.T) {
	t.Parallel()

	yesterday := time.Now().Add(-24 * time.Hour).UTC().Format("2006-01-02T15:04:05.000000Z")
	relock := func(f *fixture, glob pypitest.Package) { f.gitHub.contents[head+" uv.lock"] = lockOf(glob) }
	also := func(f *fixture, path, status string) {
		f.gitHub.comparison.Files = append(f.gitHub.comparison.Files, change.File{Path: path, SHA: head + " " + path, Status: status})
		f.gitHub.pulls[0].ChangedFiles = len(f.gitHub.comparison.Files)
		f.gitHub.contents["fork "+path], f.gitHub.contents[head+" "+path] = "old", "new"
	}
	for _, test := range []struct {
		name    string
		rules   string
		edit    func(*fixture, *pypitest.Index)
		outcome policy.Outcome
		codes   string
		detail  string
		asked   bool
	}{
		{"no rule names pypi", policyText, func(*fixture, *pypitest.Index) {}, policy.NeedsPerson, "no-update package-file unexpected-change", "uv.lock: not checked, because no rule for this repository names pypi", false},
		{"a rule for another repository", strings.Replace(lockPolicy, "acme/shop], datasources: [pypi]", "acme/other], datasources: [pypi]", 1), func(*fixture, *pypitest.Index) {}, policy.NeedsPerson, "no-update package-file unexpected-change", "uv.lock: not checked, because no rule for this repository names pypi", false},
		{"the manifest changes otherwise", lockPolicy, func(f *fixture, _ *pypitest.Index) { also(f, "pyproject.toml", "modified") }, policy.NeedsPerson, "no-update unexpected-change", "only the lowest or the exact version of a package in a list of requirements may differ", false},
		{"the manifest is new", lockPolicy, func(f *fixture, _ *pypitest.Index) { also(f, "pyproject.toml", "added") }, policy.NeedsPerson, "no-update unexpected-change", "pyproject.toml is compared only if it exists before and after", false},
		{"the manifest is a link", lockPolicy, func(f *fixture, _ *pypitest.Index) {
			also(f, "pyproject.toml", "modified")
			f.gitHub.modes = map[string]string{"fork pyproject.toml": "120000", head + " pyproject.toml": "120000"}
		}, policy.NeedsPerson, "no-update unexpected-change", "(file mode) pyproject.toml is a link", false},
		{"the manifest of another lock file", lockPolicy, func(f *fixture, _ *pypitest.Index) { also(f, "tools/pyproject.toml", "modified") }, policy.NeedsPerson, "no-update package-file unexpected-change", "uv.lock is compared only if nothing else changes but the pyproject.toml beside it", false},
		{"the manifest and another file", lockPolicy, func(f *fixture, _ *pypitest.Index) {
			also(f, "pyproject.toml", "modified")
			also(f, "app.py", "modified")
		}, policy.NeedsPerson, "no-update unexpected-change", "uv.lock is compared only if nothing else changes but the pyproject.toml beside it", false},
		{"a second lock file", lockPolicy, func(f *fixture, _ *pypitest.Index) { also(f, "tools/uv.lock", "modified") }, policy.NeedsPerson, "no-update unexpected-change", "several uv.lock files change", false},
		{"a new lock file", lockPolicy, func(f *fixture, _ *pypitest.Index) { f.gitHub.comparison.Files[0].Status = "added" }, policy.NeedsPerson, "no-update unexpected-change", "uv.lock is compared only if it exists before and after", false},
		{"a link", lockPolicy, func(f *fixture, _ *pypitest.Index) {
			f.gitHub.modes = map[string]string{"fork uv.lock": "120000", head + " uv.lock": "120000"}
		}, policy.NeedsPerson, "no-update unexpected-change", "(file mode) uv.lock is a link or submodule, or its mode changed", false},
		{"a file that became executable", lockPolicy, func(f *fixture, _ *pypitest.Index) {
			f.gitHub.modes = map[string]string{head + " uv.lock": "100755"}
		}, policy.NeedsPerson, "no-update unexpected-change", "(file mode)", false},
		{"another line changes", lockPolicy, func(f *fixture, _ *pypitest.Index) {
			f.gitHub.contents[head+" uv.lock"] = strings.Replace(f.gitHub.contents[head+" uv.lock"], ">=3.12", ">=3.8", 1)
		}, policy.NeedsPerson, "no-update unexpected-change", "new file, line 3: only the version, the sdist and the wheels of a package from pypi.org may differ", false},
		{"a lower version", lockPolicy, func(f *fixture, _ *pypitest.Index) { relock(f, globAt("3.3.9", longAgo)) }, policy.NeedsPerson, "no-update unexpected-change", "3.3.9 is not known to be higher than 3.4.0", false},
		{"the content cannot be read", lockPolicy, func(f *fixture, _ *pypitest.Index) { f.gitHub.failures["content fork"] = errDown }, policy.Hold, "incomplete-data", "commits and files", false},
		{"another object than the comparison names", lockPolicy, func(f *fixture, _ *pypitest.Index) { f.gitHub.comparison.Files[0].SHA = "other" }, policy.Hold, "incomplete-data", "commits and files", false},

		{"a hash that pypi.org does not state", lockPolicy, func(f *fixture, _ *pypitest.Index) {
			glob := globAt("3.4.1", globUploaded)
			glob.Files[1].SHA256 = strings.Repeat("c", 64)
			relock(f, glob)
		}, policy.NeedsPerson, "content-mismatch soaking", "the pinned content is not what the registry serves for this version", true},
		{"a file of another host", lockPolicy, func(f *fixture, _ *pypitest.Index) {
			glob := globAt("3.4.1", globUploaded)
			glob.Files[1].URL = "https://files.example.com/packages/" + glob.Files[1].Name
			relock(f, glob)
		}, policy.NeedsPerson, "content-mismatch soaking", "the pinned content is not what the registry serves for this version", true},
		{"a version that pypi.org does not have", lockPolicy, func(_ *fixture, index *pypitest.Index) { index.Answer(globPage, http.StatusNotFound, "") }, policy.NeedsPerson, "content-mismatch release-missing scan-impossible soaking", "pypi.org does not have version 3.4.1", true},
		{"pypi.org is down", lockPolicy, func(_ *fixture, index *pypitest.Index) { index.Answer(globPage, http.StatusBadGateway, "") }, policy.Hold, "advisories-unscanned incomplete-data registry-unreachable soaking", "the registry did not answer", true},
		{"uploaded yesterday", lockPolicy, func(f *fixture, index *pypitest.Index) {
			glob := globAt("3.4.1", yesterday)
			index.Publish(lockedGlob, "3.4.1", pypitest.Release{Files: glob.Files})
			relock(f, glob)
		}, policy.Hold, "soaking", "acme-example-glob 3.4.1 until ", true},
		{"one named wheel uploaded yesterday", lockPolicy, func(f *fixture, index *pypitest.Index) {
			glob := globAt("3.4.1", globUploaded)
			glob.Files[1].Uploaded = yesterday
			index.Publish(lockedGlob, "3.4.1", pypitest.Release{Files: glob.Files})
			relock(f, glob)
		}, policy.Hold, "soaking", "acme-example-glob 3.4.1 until ", true},
		{"yanked", lockPolicy, func(_ *fixture, index *pypitest.Index) {
			index.Publish(lockedGlob, "3.4.1", pypitest.Release{Files: globAt("3.4.1", globUploaded).Files, Yanked: true})
		}, policy.Hold, "release-withdrawn", "acme-example-glob 3.4.1: yanked on pypi.org", true},
		{"a new vulnerability", lockPolicy, func(_ *fixture, index *pypitest.Index) {
			index.Publish(lockedGlob, "3.4.1", pypitest.Release{Files: globAt("3.4.1", globUploaded).Files, Vulnerabilities: []pypitest.Vulnerability{{ID: "PYSEC-2026-7"}}})
		}, policy.Hold, "advisory-introduced", "new is PYSEC-2026-7 (unknown) in acme-example-glob", true},
		{"replaced the day after", lockPolicy, func(_ *fixture, index *pypitest.Index) {
			index.Publish(lockedGlob, "3.4.2", pypitest.Release{Files: globAt("3.4.2", "2026-03-02T09:30:15.000000Z").Files})
		}, policy.NeedsPerson, "quickly-replaced", "acme-example-glob 3.4.1 was followed within days by 3.4.2", true},
		{"a minor version, which the rule does not allow", lockPolicy, func(f *fixture, index *pypitest.Index) {
			glob := globAt("3.5.0", "2026-03-01T09:30:15.123456Z")
			index.Publish(lockedGlob, "3.5.0", pypitest.Release{Files: glob.Files})
			relock(f, glob)
		}, policy.NeedsPerson, "not-allowed", "no rule allows acme-example-glob 3.5.0 in uv.lock", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			f, index := withLock(t, test.rules)
			test.edit(f, index)
			if err := controller.New(f.options).Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := f.latest(t); got.codeOutcome != test.outcome || got.codes != strings.TrimSpace(test.codes+" verdict-missing") && got.codes != test.codes {
				t.Errorf("decision = %+v, want %s because of %s", got, test.outcome, test.codes)
			}
			if text := f.gitHub.comments[firstComment]; !strings.Contains(text, test.detail) {
				t.Errorf("the comment does not say %q: %s", test.detail, text)
			}
			if asked := index.Requests(); (len(asked) > 0) != test.asked {
				t.Errorf("pypi.org was asked for %v", asked)
			}
		})
	}
}

// TestAVersionPyPIDoesNotHaveIsAskedAboutAgain has a lock file that names a
// version before pypi.org answers for it. Once it does, only the soak is left.
func TestAVersionPyPIDoesNotHaveIsAskedAboutAgain(t *testing.T) {
	t.Parallel()

	f, index := withLock(t, lockPolicy)
	index.Answer(globPage, http.StatusNotFound, "")
	watcher := controller.New(f.options)
	for range 2 {
		if err := watcher.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := f.latest(t); got.codeOutcome != policy.NeedsPerson || !strings.Contains(got.codes, string(policy.ContentMismatch)) || !strings.Contains(got.codes, string(policy.ReleaseMissing)) {
			t.Fatalf("decision = %+v", got)
		}
		if asked := index.Requests(); !slices.Contains(asked, globPage) {
			t.Fatalf("pypi.org was asked for %v", asked)
		}
	}
	index.Answer(globPage, 0, "")
	if err := watcher.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.latest(t); got.codeOutcome != policy.Hold || got.codes != "soaking verdict-missing" {
		t.Errorf("decision = %+v", got)
	}
}

// TestALockFileUpdateIsOfferedForReviewWhenItsNotesAreComplete runs the
// controller with the desk that collects what a reviewer reads.
func TestALockFileUpdateIsOfferedForReviewWhenItsNotesAreComplete(t *testing.T) {
	t.Parallel()

	const sources = "\npackage_sources: [{package: Acme_Example.Glob, repository: acme/glob}]\n"
	for name, test := range map[string]struct {
		rules   string
		release string
		outcome policy.Outcome
		codes   string
		offered int
		asked   int
		comment string
	}{
		"named, with a release":    {lockPolicy + sources, "acme/glob@v3.4.1", policy.Hold, "verdict-missing", 1, 1, ""},
		"named, without a release": {lockPolicy + sources, "acme/glob@v3.4.0", policy.NeedsPerson, "review-impossible verdict-missing", 0, 1, "no release for the new version"},
		"not named":                {lockPolicy, "acme/glob@v3.4.1", policy.NeedsPerson, "review-impossible verdict-missing", 0, 0, "package_sources names no repository for the package"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, index := withLock(t, test.rules)
			f.askIndexAndOwners(index, owners{"acme/glob": publisherNumber})
			database := f.options.Store.(*store.Store)
			upstream := &publishers{releases: map[string]string{test.release: "Fixes a crash."}}
			f.options.Reviews = &material.Desk{GitHub: upstream, Store: database, Policy: f.options.Policy, Sources: "digest", GitHubCom: true}
			if err := controller.New(f.options).Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := f.latest(t); got.outcome != test.outcome || got.codes != test.codes || got.codeOutcome != policy.Merge {
				t.Errorf("decision = %+v", got)
			}
			offers, err := database.Offers(t.Context(), store.ClaimLimits{MaxAttempts: 1})
			if err != nil || len(offers) != test.offered || len(upstream.asked) != test.asked {
				t.Errorf("%d offers, %v, asked about %q", len(offers), err, upstream.asked)
			}
			if text := f.gitHub.comments[firstComment]; !strings.Contains(text, test.comment) {
				t.Errorf("the comment does not say %q: %s", test.comment, text)
			}
		})
	}
}

// owners is what GitHub says about the repository of each package.
type owners map[string]int64

func (o owners) Repository(_ context.Context, name string) (github.Repository, error) {
	number, known := o[name]
	if !known {
		return github.Repository{}, github.ErrNotFound
	}
	return github.Repository{ID: number, FullName: name, Public: true}, nil
}

// askIndexAndOwners forgets what the index and GitHub answered before.
func (f *fixture) askIndexAndOwners(index *pypitest.Index, numbers owners) {
	f.options.Releases = upstream.New(index.Client(), upstream.DockerHub, time.Now).WithPackages(pypi.NewClient(index.Client())).WithReleaseRepositories(numbers, f.options.Policy.ReleaseRepository)
}

// TestTheNotesOfAPackageAreTiedToItsRepositoryAndItsTags runs the controller
// twice against a database that remembers what the first poll saw.
func TestTheNotesOfAPackageAreTiedToItsRepositoryAndItsTags(t *testing.T) {
	t.Parallel()

	const list = lockPolicy + "\npackage_sources: [{package: acme-example-glob, repository: Acme/glob.kit}]\n"
	for name, test := range map[string]struct {
		rules   string
		numbers owners
		object  string
		outcome policy.Outcome
		codes   string
		comment string
	}{
		"nothing changed":                                              {list, owners{"Acme/glob.kit": 7}, "first", policy.Hold, "verdict-missing", ""},
		"another repository has the name":                              {list, owners{"Acme/glob.kit": 8}, "first", policy.NeedsPerson, "repository-replaced verdict-missing", "the name of its repository belonged to another repository before"},
		"another repository has the name, written otherwise":           {strings.Replace(list, "Acme/glob.kit", "acme/Glob.kit", 1), owners{"acme/Glob.kit": 8}, "first", policy.NeedsPerson, "repository-replaced", "the name of its repository belonged to another repository before"},
		"the entry names a repository that pypi.org would spell alike": {strings.Replace(list, "Acme/glob.kit", "Acme/glob-kit", 1), owners{"Acme/glob-kit": 8}, "first", policy.Hold, "verdict-missing", ""},
		"the tag moved":                                                {list, owners{"Acme/glob.kit": 7}, "second", policy.NeedsPerson, "source-tag-moved verdict-missing", "the git tag v3.4.1 of Acme/glob.kit points to second"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, index := withLock(t, list)
			poll := func(object string, numbers owners) logged {
				t.Helper()
				sources := &publishers{numbers: numbers, releases: map[string]string{}, objects: map[string]string{}}
				for repository := range numbers {
					sources.releases[repository+"@v3.4.1"], sources.objects[repository+"@v3.4.1"] = "Fixes a crash.", object
				}
				f.options.Reviews = &material.Desk{GitHub: sources, Store: f.options.Store.(*store.Store), Policy: f.options.Policy, Sources: "digest", GitHubCom: true}
				f.askIndexAndOwners(index, numbers)
				return f.poll(t)
			}
			if got := poll("first", owners{"Acme/glob.kit": 7}); got.outcome != policy.Hold || got.codes != "verdict-missing" {
				t.Fatalf("the first decision = %+v", got)
			}
			rules, err := policy.Parse([]byte(test.rules))
			if err != nil {
				t.Fatal(err)
			}
			f.options.Policy = rules
			if got := poll(test.object, test.numbers); got.outcome != test.outcome || !strings.Contains(got.codes, test.codes) {
				t.Errorf("decision = %+v, want %s because of %s", got, test.outcome, test.codes)
			}
			if text := f.gitHub.comments[firstComment]; !strings.Contains(text, test.comment) {
				t.Errorf("the comment does not say %q: %s", test.comment, text)
			}
		})
	}
}

// TestARepositoryThatShowsItselfOnlyToTheDeskIsNotRead has a repository that
// GitHub does not show while the facts are collected, and shows a moment later.
func TestARepositoryThatShowsItselfOnlyToTheDeskIsNotRead(t *testing.T) {
	t.Parallel()

	const name = "acme/glob"
	f, index := withLock(t, lockPolicy+"\npackage_sources: [{package: acme-example-glob, repository: "+name+"}]\n")
	database := f.options.Store.(*store.Store)
	f.options.Reviews = &material.Desk{
		GitHub: &publishers{releases: map[string]string{name + "@v3.4.1": "Fixes a crash."}},
		Store:  database, Policy: f.options.Policy, Sources: "digest", GitHubCom: true,
	}
	for _, step := range []struct {
		numbers owners
		offered int
	}{{owners{}, 0}, {owners{name: publisherNumber}, 1}} {
		f.askIndexAndOwners(index, step.numbers)
		if err := controller.New(f.options).Poll(t.Context()); (err == nil) != (step.offered == 1) {
			t.Errorf("with the numbers %v the poll ended with %v", step.numbers, err)
		}
		if got := f.latest(t); got.outcome != policy.Hold {
			t.Errorf("with the numbers %v the decision = %+v", step.numbers, got)
		}
		if offers, err := database.Offers(t.Context(), store.ClaimLimits{MaxAttempts: 1}); err != nil || len(offers) != step.offered {
			t.Errorf("with the numbers %v there are %d offers, %v", step.numbers, len(offers), err)
		}
	}
}

// TestLocksThatNameDifferentWheelsOfAVersion polls two lock files of one
// version. That each names another wheel says nothing about the version.
func TestLocksThatNameDifferentWheelsOfAVersion(t *testing.T) {
	t.Parallel()

	const mismatch = "acme-example-glob 3.4.1: the pinned content is not what the registry serves for this version"
	files := globAt("3.4.1", globUploaded).Files
	source, wheel := files[0], files[1]
	other := pypitest.File{Name: "acme_example_glob-3.4.1-cp314-cp314-win_amd64.whl", Size: 7, Uploaded: globUploaded}
	forged := wheel
	forged.SHA256 = strings.Repeat("c", 64)
	all := []pypitest.File{source, wheel, other}
	for name, test := range map[string]struct {
		during   []pypitest.File
		returned bool
	}{
		"there all the time":                         {all, false},
		"the version was gone":                       {nil, true},
		"the wheel only the first names was gone":    {[]pypitest.File{source, wheel}, false},
		"the source archive that both name was gone": {[]pypitest.File{wheel, other}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, index := withLock(t, lockPolicy)
			poll := func(stated []pypitest.File, named ...pypitest.File) logged {
				t.Helper()
				index.Publish(lockedGlob, "3.4.1", pypitest.Release{Files: stated})
				f.askIndex(index)
				f.relock(named...)
				got := f.poll(t)
				if release := f.stored(t)[0].Release; release.OtherContent {
					t.Errorf("another choice of wheels counts as other content: %+v", release)
				}
				return got
			}
			if got := poll(all, source, wheel, other); got.codes != "verdict-missing" {
				t.Fatalf("the first lock file: %+v", got)
			}
			f.aged(t, day)
			poll(test.during, source, wheel, other)
			f.aged(t, day)
			want := "verdict-missing"
			if test.returned {
				want = "soaking verdict-missing"
			}
			if got := poll(all, source, wheel); got.codes != want {
				t.Errorf("the second lock file: %+v, want %s", got, want)
			}
			poll(all, source, forged)
			if got := f.details(t, policy.ContentMismatch); !slices.Equal(got, []string{mismatch}) {
				t.Errorf("content-mismatch = %q", got)
			}
		})
	}
}

func TestALedgerThatFailsStopsTheWorkOnALockFile(t *testing.T) {
	t.Parallel()

	for _, failing := range []string{"observe", "sightings", "files returned"} {
		f, _ := withLock(t, lockPolicy)
		faulty := &faultyStore{Store: f.options.Store, failing: failing, calls: map[string]int{}}
		f.options.Store = faulty
		if err := controller.New(f.options).Poll(t.Context()); !errors.Is(err, errDown) || faulty.calls["snapshot"] != 0 {
			t.Errorf("%s: %v, %d snapshots", failing, err, faulty.calls["snapshot"])
		}
	}
}
