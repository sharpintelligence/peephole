package pypi_test

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/pypi"
	"github.com/sharpintelligence/peephole/internal/pypi/pypitest"
	"github.com/sharpintelligence/peephole/internal/uvlock"
)

const (
	packageName = "acme-example-glob"
	releasePath = "/pypi/acme-example-glob/3.4.1/json"
	listPath    = "/simple/acme-example-glob/"
	uploaded    = "2026-03-01T09:30:15.123456Z"
)

func TestReleaseStatesTheFilesAsALockFileWritesThem(t *testing.T) {
	t.Parallel()

	for stated, want := range map[string]string{
		"2026-03-01T09:30:15.123456Z": "2026-03-01T09:30:15.123Z",
		"2026-03-01T09:30:15.920000Z": "2026-03-01T09:30:15.92Z",
		"2026-03-01T09:30:15.000999Z": "2026-03-01T09:30:15Z",
		"2026-03-01T09:30:15.5Z":      "2026-03-01T09:30:15.5Z",
		"2026-03-01T09:30:15Z":        "2026-03-01T09:30:15Z",
	} {
		t.Run(stated, func(t *testing.T) {
			t.Parallel()

			index := pypitest.New(t)
			wheel, source := pypitest.Wheel(packageName, "3.4.1", stated), pypitest.Source(packageName, "3.4.1", stated)
			index.Publish(packageName, "3.4.1", pypitest.Release{Files: []pypitest.File{source, wheel}})
			release, err := pypi.NewClient(index.Client()).Release(t.Context(), packageName, "3.4.1")
			if err != nil {
				t.Fatal(err)
			}
			var files []uvlock.File
			for _, file := range release.Files {
				files = append(files, file.File)
			}
			if locked := pypitest.Locked(source, wheel); !slices.Equal(files, locked) || files[0].UploadTime != want || files[0].Wheel || !files[1].Wheel {
				t.Errorf("files = %+v, want %+v with the time %s", files, locked, want)
			}
			moment, _ := time.Parse(time.RFC3339Nano, stated)
			if first, known := release.FirstUploaded(); !known || !first.Equal(moment) || !release.Files[1].UploadedAt.Equal(moment) {
				t.Errorf("first uploaded at %s, %v", first, known)
			}
		})
	}
}

func TestAFileThatCannotBeReadIsNotPublished(t *testing.T) {
	t.Parallel()

	good := pypitest.Wheel(packageName, "3.4.1", uploaded)
	for name, edit := range map[string]func(*pypitest.File){
		"no upload time":         func(f *pypitest.File) { f.Uploaded = "" },
		"a time with an offset":  func(f *pypitest.File) { f.Uploaded = "2026-03-01T09:30:15+00:00" },
		"a time that is no time": func(f *pypitest.File) { f.Uploaded = "2026-13-41T09:30:15Z" },
		"a hash of another kind": func(f *pypitest.File) { f.SHA256 = strings.Repeat("A", 64) },
		"a short hash":           func(f *pypitest.File) { f.SHA256 = "abc" },
		"a negative size":        func(f *pypitest.File) { f.Size = -1 },
		"an egg":                 func(f *pypitest.File) { f.Kind = "bdist_egg" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			index := pypitest.New(t)
			odd := good
			odd.Name = "odd-" + good.Name
			edit(&odd)
			index.Publish(packageName, "3.4.1", pypitest.Release{Files: []pypitest.File{odd, good}})
			release, err := pypi.NewClient(index.Client()).Release(t.Context(), packageName, "3.4.1")
			if err != nil {
				t.Fatal(err)
			}
			if len(release.Files) != 1 || release.Files[0].URL != pypitest.FileHost+good.Name {
				t.Errorf("files = %+v", release.Files)
			}
		})
	}
}

func TestReleaseWithoutFilesHasNoUploadTime(t *testing.T) {
	t.Parallel()

	if first, known := (pypi.Release{}).FirstUploaded(); known || !first.IsZero() {
		t.Errorf("first uploaded at %s, %v", first, known)
	}
	early, late := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	if first, known := (pypi.Release{Files: []pypi.File{{UploadedAt: late}, {UploadedAt: early}, {UploadedAt: late}}}).FirstUploaded(); !known || !first.Equal(early) {
		t.Errorf("first uploaded at %s, %v", first, known)
	}
}

func TestYankedReleasesAndFiles(t *testing.T) {
	t.Parallel()

	index := pypitest.New(t)
	gone := pypitest.Wheel(packageName, "3.4.1", uploaded)
	gone.Yanked = true
	index.Publish(packageName, "3.4.1", pypitest.Release{Yanked: true, Files: []pypitest.File{gone}})
	release, err := pypi.NewClient(index.Client()).Release(t.Context(), packageName, "3.4.1")
	if err != nil || !release.Yanked || !release.Files[0].Yanked {
		t.Errorf("release = %+v, %v", release, err)
	}
}

func TestKnownVulnerabilities(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		release pypitest.Release
		raw     string
		want    []string
		unknown string
	}{
		{name: "none", release: pypitest.Release{}},
		{name: "two, one of them twice", release: pypitest.Release{Vulnerabilities: []pypitest.Vulnerability{{ID: "PYSEC-2026-1"}, {ID: "GHSA-aaaa-bbbb-cccc"}, {ID: "PYSEC-2026-1"}}}, want: []string{"PYSEC-2026-1", "GHSA-aaaa-bbbb-cccc"}},
		{name: "a withdrawn one", release: pypitest.Release{Vulnerabilities: []pypitest.Vulnerability{{ID: "PYSEC-2026-1", Withdrawn: "2026-02-01T00:00:00Z"}, {ID: "PYSEC-2026-2"}}}, want: []string{"PYSEC-2026-2"}},
		{name: "no list", release: pypitest.Release{Unlisted: true}, unknown: "gave no list"},
		{name: "a name that could be anything", release: pypitest.Release{Vulnerabilities: []pypitest.Vulnerability{{ID: "PYSEC-2026-2"}, {ID: "`x` [y](z)"}}}, unknown: "without a readable name"},
		{name: "an entry without a name", release: pypitest.Release{Vulnerabilities: []pypitest.Vulnerability{{}}}, unknown: "without a readable name"},
		{name: "withdrawn with an empty time counts", raw: `{"info": {"name": "acme-example-glob", "version": "3.4.1"}, "vulnerabilities": [{"id": "PYSEC-2026-3", "withdrawn": ""}]}`, want: []string{"PYSEC-2026-3"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			index := pypitest.New(t)
			index.Publish(packageName, "3.4.1", test.release)
			if test.raw != "" {
				index.Answer(releasePath, http.StatusOK, test.raw)
			}
			release, err := pypi.NewClient(index.Client()).Release(t.Context(), packageName, "3.4.1")
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(release.Vulnerabilities, test.want) || !strings.Contains(release.VulnerabilitiesUnknown, test.unknown) || (test.unknown == "") != (release.VulnerabilitiesUnknown == "") {
				t.Errorf("vulnerabilities = %v, unknown because %q", release.Vulnerabilities, release.VulnerabilitiesUnknown)
			}
		})
	}
}

func TestAnswersThatAreNoRelease(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		prepare func(*pypitest.Index)
		is      error
		says    string
	}{
		{"not there", func(*pypitest.Index) {}, pypi.ErrMissing, releasePath},
		{"gone", func(i *pypitest.Index) { i.Answer(releasePath, http.StatusGone, "") }, pypi.ErrMissing, releasePath},
		{"down", func(i *pypitest.Index) { i.Answer(releasePath, http.StatusBadGateway, "") }, nil, "answered 502"},
		{"not JSON", func(i *pypitest.Index) { i.Answer(releasePath, http.StatusOK, "<html>") }, nil, "malformed answer"},
		{"a list where text belongs", func(i *pypitest.Index) {
			i.Answer(releasePath, http.StatusOK, `{"info": {"name": "acme-example-glob", "version": "3.4.1"}, "vulnerabilities": [{"id": "PYSEC-2026-3", "withdrawn": false}]}`)
		}, nil, "malformed answer"},
		{"too large", func(i *pypitest.Index) {
			i.Answer(releasePath, http.StatusOK, `{"info": {"summary": "`+strings.Repeat("a", 32<<20)+`"}}`)
		}, nil, "larger than"},
		{"another version", func(i *pypitest.Index) { i.Publish(packageName, "3.4.1", pypitest.Release{NamedAs: "3.4.1.0"}) }, pypi.ErrAnother, "3.4.1 was asked for"},
		{"another package", func(i *pypitest.Index) {
			i.Answer(releasePath, http.StatusOK, `{"info": {"name": "acme-example-globs", "version": "3.4.1"}, "vulnerabilities": []}`)
		}, pypi.ErrAnother, "was asked for"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			index := pypitest.New(t)
			test.prepare(index)
			_, err := pypi.NewClient(index.Client()).Release(t.Context(), packageName, "3.4.1")
			if err == nil || !strings.Contains(err.Error(), test.says) || test.is != nil && !errors.Is(err, test.is) || test.is == nil && (errors.Is(err, pypi.ErrMissing) || errors.Is(err, pypi.ErrAnother)) {
				t.Errorf("err = %v, want %q and %v", err, test.says, test.is)
			}
		})
	}
}

func TestTheNameOfAPackageIsComparedAsPyPIComparesIt(t *testing.T) {
	t.Parallel()

	index := pypitest.New(t)
	index.Answer(releasePath, http.StatusOK, `{"info": {"name": "Acme_Example.Glob", "version": "3.4.1"}, "vulnerabilities": []}`)
	if _, err := pypi.NewClient(index.Client()).Release(t.Context(), packageName, "3.4.1"); err != nil {
		t.Error(err)
	}
}

func TestVersions(t *testing.T) {
	t.Parallel()

	index := pypitest.New(t)
	client := pypi.NewClient(index.Client())
	if _, err := client.Versions(t.Context(), packageName); !errors.Is(err, pypi.ErrMissing) {
		t.Errorf("err = %v", err)
	}
	index.Publish(packageName, "3.4.0", pypitest.Release{})
	index.List(packageName, "3.4.1", "not a version")
	if versions, err := client.Versions(t.Context(), packageName); err != nil || !slices.Equal(versions, []string{"3.4.0", "3.4.1", "not a version"}) {
		t.Errorf("versions = %q, %v", versions, err)
	}
	if asked := index.Requests(); !slices.Equal(asked, []string{listPath, listPath}) {
		t.Errorf("asked for %v", asked)
	}
	for body, says := range map[string]string{`{"files": []}`: "gave no list of versions", `{"versions": "all"}`: "malformed answer"} {
		index.Answer(listPath, http.StatusOK, body)
		if _, err := client.Versions(t.Context(), packageName); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: err = %v", body, err)
		}
	}
}

func TestPageOfEscapesWhatItIsGiven(t *testing.T) {
	t.Parallel()

	if page := pypi.PageOf("a b", "1/2"); page != "https://pypi.org/pypi/a%20b/1%2F2/json" {
		t.Errorf("page = %s", page)
	}
}

func TestAClientWhoseRequestFails(t *testing.T) {
	t.Parallel()

	client := pypi.NewClient(&http.Client{Transport: failing{}})
	if _, err := client.Release(t.Context(), packageName, "3.4.1"); err == nil || errors.Is(err, pypi.ErrMissing) {
		t.Errorf("err = %v", err)
	}
}

type failing struct{}

func (failing) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no network")
}

func TestFollowers(t *testing.T) {
	t.Parallel()

	listed := []string{
		"1.2.2", "1.2.3", "1.2.10", "1.2.4", "1.2.4", "1.3.0", "2.2.5", "1.2", "1.2.3.1",
		"1.2.3.post2", "1.2.3.post10", "1.2.3.post1", "1.2.3.post", "1.2.3.post1.dev1", "1.2.3.post01", "1.2.30.post1", "1.2.4.post1",
		"1.2.5rc1", "1.2.5.dev0", "1.2.6+local", "1!1.2.7", "v1.2.8", "1.2.9a1", "", "1.2.x",
	}
	for release, want := range map[string][]string{
		"1.2.3": {"1.2.3.post1", "1.2.3.post2", "1.2.3.post10", "1.2.3.1", "1.2.4", "1.2.10"},
		"1.2":   {"1.2.2", "1.2.3", "1.2.3.1", "1.2.4", "1.2.10"},
		"1.3.0": nil,
		"1":     nil,
		"2.2.4": {"2.2.5"},
	} {
		if got := pypi.Followers(release, listed); !slices.Equal(got, want) {
			t.Errorf("followers of %s = %q, want %q", release, got, want)
		}
	}
}

func ExampleFollowers() {
	fmt.Println(pypi.Followers("2.1.0", []string{"2.0.9", "2.1.0", "2.1.0.post1", "2.1.1", "2.1.2rc1", "2.2.0"}))
	// Output: [2.1.0.post1 2.1.1]
}
