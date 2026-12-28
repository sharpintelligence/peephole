package upstream_test

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/pypi"
	"github.com/sharpintelligence/peephole/internal/pypi/pypitest"
	"github.com/sharpintelligence/peephole/internal/upstream"
	"github.com/sharpintelligence/peephole/internal/uvlock"
)

const (
	lockedPackage  = "acme-example-glob"
	lockedRelease  = "3.4.1"
	lockedPage     = "/pypi/acme-example-glob/3.4.1/json"
	lockedVersions = "/simple/acme-example-glob/"
	wheelUploaded  = "2026-03-01T09:30:15.123456Z"
	sourceUploaded = "2026-03-01T09:30:10.000000Z"
)

// lockedFiles are the files of the release every test starts from: a source
// archive, the wheel a lock file names with it, and a wheel for another
// platform that came a month later and that the lock file does not name.
func lockedFiles() (source, wheel, late pypitest.File) {
	source, wheel = pypitest.Source(lockedPackage, lockedRelease, sourceUploaded), pypitest.Wheel(lockedPackage, lockedRelease, wheelUploaded)
	late = pypitest.File{Name: "acme_example_glob-3.4.1-cp314-cp314-win_amd64.whl", Size: 7, Uploaded: "2026-04-02T00:00:00.000000Z"}
	return source, wheel, late
}

func packageIndex(t *testing.T) (*pypitest.Index, *upstream.Resolver, facts.Update) {
	t.Helper()
	index := pypitest.New(t)
	source, wheel, late := lockedFiles()
	index.Publish(lockedPackage, "3.4.0", pypitest.Release{Files: []pypitest.File{pypitest.Wheel(lockedPackage, "3.4.0", "2026-01-10T08:00:00.000000Z")}})
	index.Publish(lockedPackage, lockedRelease, pypitest.Release{Files: []pypitest.File{source, wheel, late}})
	resolver := upstream.New(index.Client(), upstream.DockerHub, func() time.Time { return now }).WithPackages(pypi.NewClient(index.Client()))
	update := facts.Update{
		Datasource: facts.PyPI, Package: lockedPackage, OldVersion: "3.4.0", NewVersion: lockedRelease,
		NewDigest: uvlock.Digest(pypitest.Locked(source, wheel)), LockedFiles: pypitest.Addresses(source, wheel),
	}
	return index, resolver, update
}

func follow(index *pypitest.Index, release, uploaded string) {
	index.Publish(lockedPackage, release, pypitest.Release{Files: []pypitest.File{pypitest.Wheel(lockedPackage, release, uploaded)}})
}

func TestPackagesOfPyPI(t *testing.T) {
	t.Parallel()

	good := outcome{availability: facts.Available, content: facts.ContentMatches}
	differs, yanked, yankedFile, down := good, good, good, unreachable
	differs.content, yanked.withdrawn, yankedFile.withdrawn = facts.ContentDiffers, "yanked on pypi.org", "yanked on pypi.org in one of the files the lock file names"
	yankedAndOther := differs
	yankedAndOther.withdrawn = yanked.withdrawn
	notPublished := outcome{availability: facts.Missing, content: facts.ContentDiffers}
	followed := func(by string) outcome {
		superseded := good
		superseded.superseded = by
		return superseded
	}
	republish := func(edit func(release *pypitest.Release, source, wheel, late *pypitest.File)) func(*pypitest.Index, *facts.Update) {
		return func(index *pypitest.Index, _ *facts.Update) {
			source, wheel, late := lockedFiles()
			var release pypitest.Release
			edit(&release, &source, &wheel, &late)
			release.Files = append(release.Files, source, wheel, late)
			index.Publish(lockedPackage, lockedRelease, release)
		}
	}
	lock := func(files ...pypitest.File) func(*pypitest.Index, *facts.Update) {
		return func(_ *pypitest.Index, update *facts.Update) {
			update.NewDigest, update.LockedFiles = uvlock.Digest(pypitest.Locked(files...)), pypitest.Addresses(files...)
		}
	}
	source, wheel, late := lockedFiles()
	for _, test := range []struct {
		name     string
		prepare  func(*pypitest.Index, *facts.Update)
		want     outcome
		uploaded string
	}{
		{"the files the lock file names", func(*pypitest.Index, *facts.Update) {}, good, wheelUploaded},
		{"only the wheel", lock(wheel), good, wheelUploaded},
		{"only the source archive", lock(source), good, sourceUploaded},
		{"a wheel that came later too", lock(source, wheel, late), good, late.Uploaded},
		{"the files in another order", lock(wheel, source), good, wheelUploaded},

		{"another hash", republish(func(_ *pypitest.Release, _, wheel, _ *pypitest.File) { wheel.SHA256 = strings.Repeat("b", 64) }), differs, ""},
		{"another size", republish(func(_ *pypitest.Release, source, _, _ *pypitest.File) { source.Size++ }), differs, ""},
		{"another upload time", republish(func(_ *pypitest.Release, _, wheel, _ *pypitest.File) { wheel.Uploaded = "2026-03-01T09:30:15.124000Z" }), differs, ""},
		{"an upload time that cannot be read", republish(func(_ *pypitest.Release, _, wheel, _ *pypitest.File) { wheel.Uploaded = "yesterday" }), differs, ""},
		{"the wheel is said to be a source archive", republish(func(_ *pypitest.Release, _, wheel, _ *pypitest.File) { wheel.Kind = "sdist" }), differs, ""},
		{"the wheel is of a kind nobody names", republish(func(_ *pypitest.Release, _, wheel, _ *pypitest.File) { wheel.Kind = "bdist_egg" }), differs, ""},
		{"a file the index lacks", republish(func(_ *pypitest.Release, _, wheel, _ *pypitest.File) {
			wheel.Name = "acme_example_glob-3.4.1-py2-none-any.whl"
		}), differs, ""},
		{"the index has no file at all", func(index *pypitest.Index, _ *facts.Update) {
			index.Publish(lockedPackage, lockedRelease, pypitest.Release{})
		}, differs, ""},
		{"the index has two files at the address", func(index *pypitest.Index, _ *facts.Update) {
			index.Publish(lockedPackage, lockedRelease, pypitest.Release{Files: []pypitest.File{source, wheel, wheel}})
		}, differs, ""},
		{"a file of another host under the same name", func(_ *pypitest.Index, update *facts.Update) {
			update.LockedFiles[1] = "https://files.example.com/packages/" + wheel.Name
		}, differs, ""},
		{"a file of another version", func(index *pypitest.Index, update *facts.Update) {
			old := pypitest.Wheel(lockedPackage, "3.4.0", "2026-01-10T08:00:00.000000Z")
			update.NewDigest, update.LockedFiles = uvlock.Digest(pypitest.Locked(old)), pypitest.Addresses(old)
		}, differs, ""},
		{"a file named twice", func(_ *pypitest.Index, update *facts.Update) {
			update.LockedFiles = append(update.LockedFiles, update.LockedFiles[1])
		}, differs, ""},
		{"no file is named", func(_ *pypitest.Index, update *facts.Update) {
			update.NewDigest, update.LockedFiles = uvlock.Digest(nil), nil
		}, outcome{availability: facts.Available, content: facts.ContentUnverified}, ""},

		{"the release was yanked", republish(func(release *pypitest.Release, _, _, _ *pypitest.File) { release.Yanked = true }), yanked, wheelUploaded},
		{"a named file was yanked", republish(func(_ *pypitest.Release, source, _, _ *pypitest.File) { source.Yanked = true }), yankedFile, wheelUploaded},
		{"a file that is not named was yanked", republish(func(_ *pypitest.Release, _, _, late *pypitest.File) { late.Yanked = true }), good, wheelUploaded},
		{"yanked, and other content", republish(func(release *pypitest.Release, _, wheel, _ *pypitest.File) {
			release.Yanked, wheel.Size = true, wheel.Size+1
		}), yankedAndOther, ""},

		{"the version does not exist", func(index *pypitest.Index, _ *facts.Update) { index.Answer(lockedPage, http.StatusNotFound, "") }, notPublished, ""},
		{"the index answers about another version", func(index *pypitest.Index, _ *facts.Update) {
			index.Publish(lockedPackage, lockedRelease, pypitest.Release{NamedAs: "3.4.1.0"})
		}, notPublished, ""},
		{"the index is down", func(index *pypitest.Index, _ *facts.Update) { index.Answer(lockedPage, http.StatusBadGateway, "") }, down, ""},
		{"the list of versions is down", func(index *pypitest.Index, _ *facts.Update) { index.Answer(lockedVersions, http.StatusBadGateway, "") }, down, ""},
		{"there is no list of versions", func(index *pypitest.Index, _ *facts.Update) { index.Answer(lockedVersions, http.StatusNotFound, "") }, down, ""},

		{"a patch within three days", func(index *pypitest.Index, _ *facts.Update) {
			follow(index, "3.4.2", "2026-03-04T09:30:10.000000Z")
		}, followed("3.4.2"), wheelUploaded},
		{"a patch after more than three days", func(index *pypitest.Index, _ *facts.Update) {
			follow(index, "3.4.2", "2026-03-04T09:30:10.000001Z")
		}, good, wheelUploaded},
		{"a post-release within three days", func(index *pypitest.Index, _ *facts.Update) {
			follow(index, "3.4.1.post1", "2026-03-01T12:00:00.000000Z")
		}, followed("3.4.1.post1"), wheelUploaded},
		{"a post-release and then a patch", func(index *pypitest.Index, _ *facts.Update) {
			follow(index, "3.4.2", "2026-03-02T12:00:00.000000Z")
			follow(index, "3.4.1.post1", "2026-03-01T12:00:00.000000Z")
		}, followed("3.4.2"), wheelUploaded},
		{"a quick patch and a late one", func(index *pypitest.Index, _ *facts.Update) {
			follow(index, "3.4.3", "2026-05-01T00:00:00.000000Z")
			follow(index, "3.4.2", "2026-03-02T12:00:00.000000Z")
		}, followed("3.4.2"), wheelUploaded},
		{"a quick release of the next line", func(index *pypitest.Index, _ *facts.Update) {
			follow(index, "3.5.0", "2026-03-02T12:00:00.000000Z")
		}, good, wheelUploaded},
		{"a quick release candidate", func(index *pypitest.Index, _ *facts.Update) {
			follow(index, "3.4.2rc1", "2026-03-02T12:00:00.000000Z")
		}, good, wheelUploaded},
		{"a later version without a file", func(index *pypitest.Index, _ *facts.Update) {
			index.Publish(lockedPackage, "3.4.2", pypitest.Release{})
		}, down, ""},
		{"a later version that is listed and not there", func(index *pypitest.Index, _ *facts.Update) { index.List(lockedPackage, "3.4.2") }, down, ""},
		{"a later version that answers about another version", func(index *pypitest.Index, _ *facts.Update) {
			index.Publish(lockedPackage, "3.4.2", pypitest.Release{NamedAs: "3.4.2.0"})
		}, down, ""},
		{"a quick patch after a later version that is not there", func(index *pypitest.Index, _ *facts.Update) {
			index.List(lockedPackage, "3.4.2")
			follow(index, "3.4.3", "2026-03-02T12:00:00.000000Z")
		}, down, ""},
		{"a later version of the next line that is not there", func(index *pypitest.Index, _ *facts.Update) { index.List(lockedPackage, "3.5.0") }, good, wheelUploaded},
		{"a later version cannot be asked about", func(index *pypitest.Index, _ *facts.Update) {
			follow(index, "3.4.2", "2026-03-02T12:00:00.000000Z")
			index.Answer("/pypi/acme-example-glob/3.4.2/json", http.StatusBadGateway, "")
		}, down, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			index, resolver, update := packageIndex(t)
			test.prepare(index, &update)
			release, err := resolver.Resolve(t.Context(), update, upstream.MergeAnswerAge)
			if got := describe(release, err); got != test.want {
				t.Errorf("outcome = %+v, error %v, want %+v", got, err, test.want)
			}
			if release.Source != "https://pypi.org/pypi/acme-example-glob/3.4.1/json" || release.TagsListed || release.TagsUnlisted != "" || len(release.Newer) != 0 {
				t.Errorf("release = %+v", release)
			}
			confirmed := release.Content == facts.ContentMatches
			if _, started := release.SoakStart(); started != confirmed || confirmed != (release.UploadedAt != nil) || confirmed != (test.uploaded != "") {
				t.Fatalf("content %s, uploaded at %v, want %q, soak started: %t", release.Content, release.UploadedAt, test.uploaded, started)
			}
			if !confirmed {
				return
			}
			if want, _ := time.Parse(time.RFC3339Nano, test.uploaded); !release.UploadedAt.Equal(want) {
				t.Errorf("uploaded at %s, want %s", release.UploadedAt, want)
			}
			if release.NotServed || slices.ContainsFunc(update.LockedFiles, func(address string) bool { return !release.Files[address] }) {
				t.Errorf("confirmed without a file: %v", release.Files)
			}
			if release.ServedDigest != update.NewDigest {
				t.Errorf("served %s for the pinned %s", release.ServedDigest, update.NewDigest)
			}
		})
	}
}

// TestLaterVersionsOfAPackageAreAskedAboutUpToALimit has a line with more
// later versions than are asked about one by one.
func TestLaterVersionsOfAPackageAreAskedAboutUpToALimit(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		later    int
		unlisted bool
		asked    int
	}{{30, false, 32}, {31, true, 2}} {
		t.Run(strconv.Itoa(test.later), func(t *testing.T) {
			t.Parallel()

			index, resolver, update := packageIndex(t)
			for patch := range test.later {
				follow(index, fmt.Sprintf("3.4.%d", patch+2), "2026-05-01T00:00:00.000000Z")
			}
			release, err := resolver.Resolve(t.Context(), update, upstream.MergeAnswerAge)
			if got, want := describe(release, err), (outcome{availability: facts.Available, content: facts.ContentMatches}); got != want {
				t.Fatalf("outcome = %+v, error %v", got, err)
			}
			if unlisted := strings.Contains(release.TagsUnlisted, "more later versions of its line than are asked about"); unlisted != test.unlisted || release.UploadedAt == nil {
				t.Errorf("release = %+v", release)
			}
			if asked := index.Requests(); len(asked) != test.asked {
				t.Errorf("asked %d times: %v", len(asked), asked)
			}
		})
	}
}

// TestAVersionPyPIDoesNotHaveIsAskedAboutAtEveryPoll makes sure that only an
// answer about a version that exists is remembered.
func TestAVersionPyPIDoesNotHaveIsAskedAboutAtEveryPoll(t *testing.T) {
	t.Parallel()

	index, resolver, update := packageIndex(t)
	index.Answer(lockedPage, http.StatusNotFound, "")
	for range 2 {
		release, err := resolver.Resolve(t.Context(), update, upstream.PollAnswerAge)
		if got, want := describe(release, err), (outcome{availability: facts.Missing, content: facts.ContentDiffers}); got != want || !release.CheckedAt.Equal(now) {
			t.Fatalf("outcome = %+v, error %v", got, err)
		}
		if asked := index.Requests(); !slices.Equal(asked, []string{lockedPage}) {
			t.Fatalf("asked for %v", asked)
		}
	}
	index.Answer(lockedPage, 0, "")
	for _, want := range [][]string{{lockedPage, lockedVersions}, nil} {
		release, err := resolver.Resolve(t.Context(), update, upstream.PollAnswerAge)
		if release.Content != facts.ContentMatches || err != nil {
			t.Fatalf("release = %+v, %v", release, err)
		}
		if asked := index.Requests(); !slices.Equal(asked, want) {
			t.Errorf("asked for %v, want %v", asked, want)
		}
	}
}

// TestPackagesAreUnsupportedWithoutAClient covers a resolver that was never
// given one, as in a replay.
func TestPackagesAreUnsupportedWithoutAClient(t *testing.T) {
	t.Parallel()

	index, _, update := packageIndex(t)
	resolver := upstream.New(index.Client(), upstream.DockerHub, func() time.Time { return now })
	if got := describe(resolver.Resolve(t.Context(), update, upstream.MergeAnswerAge)); got != unsupported || len(index.Requests()) != 0 {
		t.Errorf("outcome = %+v", got)
	}
}

// TestTheResolverSaysWhichNamedFilesPyPIStates also has a later version that
// cannot be asked about, which fails the lookup after the files were compared.
func TestTheResolverSaysWhichNamedFilesPyPIStates(t *testing.T) {
	t.Parallel()

	source, wheel, late := lockedFiles()
	for name, test := range map[string]struct {
		stated    []pypitest.File
		down      bool
		files     []bool
		notServed bool
	}{
		"both":                       {[]pypitest.File{source, wheel, late}, false, []bool{true, true}, false},
		"both, then a failed lookup": {[]pypitest.File{source, wheel}, true, []bool{true, true}, false},
		"only the source archive":    {[]pypitest.File{source, late}, false, []bool{true, false}, false},
		"the wheel twice":            {[]pypitest.File{source, wheel, wheel}, false, []bool{true, false}, false},
		"only another file":          {[]pypitest.File{late}, false, []bool{false, false}, false},
		"no file at all":             {nil, false, []bool{false, false}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			index, resolver, update := packageIndex(t)
			index.Publish(lockedPackage, lockedRelease, pypitest.Release{Files: test.stated})
			if test.down {
				index.Answer(lockedVersions, http.StatusBadGateway, "")
			}
			release, err := resolver.Resolve(t.Context(), update, upstream.MergeAnswerAge)
			if (err != nil) != test.down {
				t.Fatal(err)
			}
			want := map[string]bool{update.LockedFiles[0]: test.files[0], update.LockedFiles[1]: test.files[1]}
			if !maps.Equal(release.Files, want) || release.NotServed != test.notServed {
				t.Errorf("files = %v, want %v, not served = %t", release.Files, want, release.NotServed)
			}
		})
	}
}

func TestTheRepositoryOfAPackageIsIdentified(t *testing.T) {
	t.Parallel()

	named := &policy.Policy{PackageSources: []policy.PackageSource{{Package: "Acme_Example.Glob", Repository: "Acme/glob"}}}
	asked := []string{"Acme/glob"}
	for name, test := range map[string]struct {
		rules  *policy.Policy
		gitHub repositories
		number int64
		asked  []string
		failed bool
	}{
		"public":               {named, repositories{found: github.Repository{ID: 7, FullName: "Acme/glob", Public: true}}, 7, asked, false},
		"renamed":              {named, repositories{found: github.Repository{ID: 7, FullName: "acme/other", Public: true}}, 7, asked, false},
		"private or gone":      {named, repositories{failure: github.ErrNotFound}, 0, asked, false},
		"GitHub is down":       {named, repositories{failure: errors.New("down")}, 0, asked, true},
		"answer has no number": {named, repositories{found: github.Repository{FullName: "Acme/glob", Public: true}}, 0, asked, true},
		"no entry":             {&policy.Policy{}, repositories{found: github.Repository{ID: 7}}, 0, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, resolver, update := packageIndex(t)
			release, err := resolver.WithReleaseRepositories(&test.gitHub, test.rules.ReleaseRepository).Resolve(t.Context(), update, upstream.MergeAnswerAge)
			if (err != nil) != test.failed || (release.Availability == facts.Unreachable) != test.failed || release.RepositoryID != test.number || !slices.Equal(test.gitHub.asked, test.asked) {
				t.Errorf("release = %+v, asked %q, %v", release, test.gitHub.asked, err)
			}
			if release.ServedDigest != update.NewDigest || len(release.Files) != len(update.LockedFiles) {
				t.Errorf("what pypi.org stated is lost: %+v", release)
			}
		})
	}
}
