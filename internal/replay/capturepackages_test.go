package replay_test

import (
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/pypi/pypitest"
	"github.com/sharpintelligence/peephole/internal/replay"
)

const (
	globReleased  = "2026-03-01T09:30:15.123456Z"
	soonAfter     = "2026-03-02T05:10:00.000000Z"
	afterAsOf     = "2026-05-10T00:00:00.000000Z"
	globVersion   = "3.4.1"
	globOld       = "3.4.0"
	globFollower  = "3.4.2"
	todaysAdvice  = "the known vulnerabilities in pypi are those pypi.org lists today"
	followerFile  = globAnswers + globFollower + ".json"
	yankedToday   = glob + " " + globVersion + " or one of its files is yanked today"
	undatedLater  = "pypi.org lists " + glob + " " + globFollower + " and does not say when a file of it was uploaded"
	otherFiles    = "the files pypi.org states for " + glob + " " + globVersion + " are not those the lock file names"
	unlistedFlaws = "the known vulnerabilities of " + glob + " " + globVersion + " are not recorded"
)

func globFiles(version, uploaded string) []pypitest.File {
	return []pypitest.File{pypitest.Source(glob, version, uploaded), pypitest.Wheel(glob, version, uploaded)}
}

func globLock(version, uploaded string) string {
	return pypitest.LockText([]string{glob}, pypitest.Package{Name: glob, Version: version, Files: globFiles(version, uploaded)})
}

// captureLock records a pull request that moves one package in a uv.lock file.
func captureLock(t *testing.T, prepare func(*pypitest.Index), request func(*replay.CaptureRequest)) (*replay.Case, string, error) {
	t.Helper()
	return captureLockWith(t, nil, prepare, request)
}

// captureLockWith is captureLock with more answers of GitHub.
func captureLockWith(t *testing.T, gitHub map[string]any, prepare func(*pypitest.Index), request func(*replay.CaptureRequest)) (*replay.Case, string, error) {
	t.Helper()
	index := pypitest.New(t)
	index.Publish(glob, globOld, pypitest.Release{Files: globFiles(globOld, "2026-01-10T08:00:00.000000Z")})
	index.Publish(glob, globVersion, pypitest.Release{Files: globFiles(globVersion, globReleased)})
	if prepare != nil {
		prepare(index)
	}
	answers := newRecordedGitHub(t)
	answers.moves(t, lockOfTheCases, globLock(globOld, "2026-01-10T08:00:00.000000Z"), globLock(globVersion, globReleased))
	maps.Copy(answers, gitHub)
	answers["/repos/acme/shop/issues/7/events"] = list{}
	answers["/repos/acme/shop/pulls/7"].(object)["title"] = "Update dependency " + glob + " to v" + globVersion
	output := ""
	recorded, err := captureWith(t, "https://api.github.com", answers, index.Client().Transport, func(r *replay.CaptureRequest) {
		r.Policy, r.Scans, output = policyWith(t, "[docker]", "[docker, pypi]"), "", r.Output
		r.Expect = replay.Expectation{Outcome: policy.NeedsPerson, CaughtBy: replay.ByCode, Reasons: []policy.Code{policy.ReviewImpossible}, Why: "The repository of the package is not public."}
		if request != nil {
			request(r)
		}
	})
	return recorded, output, err
}

func TestCaptureRecordsWhatPyPISays(t *testing.T) {
	t.Parallel()

	released := []string{globAnswers + "3.4.0.json", globAnswers + "3.4.1.json", globVersions}
	unread := []policy.Code{policy.ReviewImpossible}
	for name, test := range map[string]struct {
		prepare func(*pypitest.Index)
		files   []string
		gaps    []string
		codes   []policy.Code
	}{
		"an ordinary release": {nil, released, nil, unread},
		"a version that soon followed": {func(index *pypitest.Index) {
			index.Publish(glob, globFollower, pypitest.Release{Files: globFiles(globFollower, soonAfter)})
		}, append(slices.Clone(released[:2]), followerFile, globVersions), nil, []policy.Code{policy.QuicklyReplaced}},
		"a version from after the case": {func(index *pypitest.Index) {
			index.Publish(glob, globFollower, pypitest.Release{Files: globFiles(globFollower, afterAsOf)})
		}, released, nil, unread},
		"a version of another line": {func(index *pypitest.Index) { index.List(glob, "4.0.0") }, released, nil, unread},
		"a version without a file": {func(index *pypitest.Index) {
			index.Publish(glob, globFollower, pypitest.Release{})
		}, released, []string{undatedLater}, unread},
		"a version that is only listed": {func(index *pypitest.Index) { index.List(glob, globFollower) }, released, []string{undatedLater}, unread},
		"a wheel from after the case": {func(index *pypitest.Index) {
			late := pypitest.File{Name: "acme_example_glob-3.4.1-cp314-cp314-win_amd64.whl", Size: 7, Uploaded: afterAsOf, Yanked: true}
			index.Publish(glob, globVersion, pypitest.Release{Files: append(globFiles(globVersion, globReleased), late)})
		}, released, nil, unread},
		"a release that is yanked today": {func(index *pypitest.Index) {
			index.Publish(glob, globVersion, pypitest.Release{Files: globFiles(globVersion, globReleased), Yanked: true})
		}, released, []string{yankedToday}, unread},
		"a file that is yanked today": {func(index *pypitest.Index) {
			files := globFiles(globVersion, globReleased)
			files[1].Yanked = true
			index.Publish(glob, globVersion, pypitest.Release{Files: files})
		}, released, []string{yankedToday}, unread},
		"a file that is gone today": {func(index *pypitest.Index) {
			index.Publish(glob, globVersion, pypitest.Release{Files: globFiles(globVersion, globReleased)[:1]})
		}, released[:2], []string{otherFiles}, []policy.Code{policy.ContentMismatch, policy.Soaking}},
		"a known vulnerability": {func(index *pypitest.Index) {
			index.Publish(glob, globVersion, pypitest.Release{Files: globFiles(globVersion, globReleased), Vulnerabilities: []pypitest.Vulnerability{{ID: "PYSEC-2026-1"}, {ID: "PYSEC-2026-2", Withdrawn: "2026-04-01T00:00:00Z"}}})
		}, released, nil, []policy.Code{policy.AdvisoryIntroduced}},
		"no list of vulnerabilities": {func(index *pypitest.Index) {
			index.Publish(glob, globVersion, pypitest.Release{Files: globFiles(globVersion, globReleased), Unlisted: true})
		}, released, []string{unlistedFlaws}, []policy.Code{policy.AdvisoriesUnscanned}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			recorded, output, err := captureLock(t, test.prepare, nil)
			if err != nil {
				t.Fatal(err)
			}
			if files := filesBelow(t, output, replay.PyPIName); !slices.Equal(files, slices.Sorted(slices.Values(test.files))) {
				t.Errorf("recorded %v, want %v", files, test.files)
			}
			for _, want := range append([]string{todaysAdvice}, test.gaps...) {
				if !slices.ContainsFunc(recorded.Gaps, func(gap string) bool { return strings.HasPrefix(gap, want) }) {
					t.Errorf("no gap says %q: %q", want, recorded.Gaps)
				}
			}
			if gaps := 2 + len(test.gaps); len(recorded.Gaps) != gaps {
				t.Errorf("%d gaps, want %d: %q", len(recorded.Gaps), gaps, recorded.Gaps)
			}
			rehearsal, err := replay.Rehearse(t.Context(), recorded, policyWith(t, "[docker]", "[docker, pypi]"))
			if err != nil {
				t.Fatal(err)
			}
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.codes) {
				t.Errorf("codes = %v, want %v: %+v", codes, test.codes, rehearsal.Code.Reasons)
			}
			if len(recorded.Releases) != 0 || len(rehearsal.Snapshot.Updates) != 1 {
				t.Errorf("releases = %+v, updates = %+v", recorded.Releases, rehearsal.Snapshot.Updates)
			}
		})
	}
}

func TestCaptureRecordsTheReleaseNotesOfAPackage(t *testing.T) {
	t.Parallel()

	const repository = "acme-example/glob"
	for name, test := range map[string]struct {
		today   string
		notes   int
		renamed map[string]string
		codes   []policy.Code
	}{
		"named in the policy": {repository, 1, nil, []policy.Code{}},
		"renamed":             {"acme-example/globe", 0, map[string]string{repository: "acme-example/globe"}, []policy.Code{policy.ReviewImpossible}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			recorded, _, err := captureLockWith(t, map[string]any{
				"/repos/" + repository:                           object{"full_name": test.today, "private": false, "visibility": "public"},
				"tags " + repository:                             "v3.4.0 v3.4.1",
				"/repos/" + repository + "/releases":             list{},
				"/repos/" + repository + "/releases/tags/v3.4.1": release(repository, "v3.4.1", globReleased, globReleased, "Two fixes."),
			}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(recorded.ReleaseNotes) != test.notes || !maps.Equal(recorded.RenamedSources, test.renamed) || len(recorded.PrivateSources) != 0 {
				t.Errorf("notes = %+v, renamed = %v, private = %v", recorded.ReleaseNotes, recorded.RenamedSources, recorded.PrivateSources)
			}
			rehearsal, err := replay.Rehearse(t.Context(), recorded, policyWith(t, "[docker]", "[docker, pypi]"))
			if err != nil {
				t.Fatal(err)
			}
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.codes) {
				t.Errorf("codes = %v, want %v", codes, test.codes)
			}
		})
	}
}

func TestCaptureRefusesWhatPyPIDoesNotSay(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		prepare func(*pypitest.Index)
		want    string
	}{
		"a release it does not have": {func(index *pypitest.Index) {
			index.Answer("/pypi/"+glob+"/"+globVersion+"/json", http.StatusNotFound, "")
		}, "pypi.org does not have it"},
		"no list of versions": {func(index *pypitest.Index) {
			index.Answer("/simple/"+glob+"/", http.StatusInternalServerError, "")
		}, "answered 500"},
		"a later version it does not answer about": {func(index *pypitest.Index) {
			index.List(glob, globFollower)
			index.Answer("/pypi/"+glob+"/"+globFollower+"/json", http.StatusInternalServerError, "")
		}, "answered 500"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, output, err := captureLock(t, test.prepare, nil)
			if !errors.Is(err, replay.ErrCapture) || !strings.Contains(err.Error(), "pypi.org does not say what it answered then") || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
			if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the directory of the case is there: %v", err)
			}
		})
	}
}

func TestCaptureAsksPyPINothingWithoutARuleForIt(t *testing.T) {
	t.Parallel()

	var index *pypitest.Index
	recorded, output, err := captureLock(t, func(asked *pypitest.Index) { index = asked }, func(r *replay.CaptureRequest) { r.Policy = syntheticPolicy(t) })
	if err != nil {
		t.Fatal(err)
	}
	if asked, files := index.Requests(), filesBelow(t, output, replay.PyPIName); len(asked) != 0 || len(files) != 0 {
		t.Errorf("asked for %v, recorded %v", asked, files)
	}
	rehearsal, err := replay.Rehearse(t.Context(), recorded, syntheticPolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	if hasGap(recorded, "no image scan") || len(rehearsal.Snapshot.Updates) != 0 || slices.Contains(rehearsal.Codes(), policy.AdvisoriesUnscanned) {
		t.Errorf("gaps = %q, updates = %+v, codes = %v", recorded.Gaps, rehearsal.Snapshot.Updates, rehearsal.Codes())
	}
}

func TestCaptureOfAPackageCutsAtTheChosenMoment(t *testing.T) {
	t.Parallel()

	follow := func(index *pypitest.Index) {
		index.Publish(glob, globFollower, pypitest.Release{Files: globFiles(globFollower, "2026-05-03T12:00:00.000000Z")})
	}
	for name, test := range map[string]struct {
		at   time.Time
		kept bool
	}{
		"a second before the upload": {time.Date(2026, 5, 3, 11, 59, 59, 0, time.UTC), false},
		"at the upload":              {time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC), true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, output, err := captureLock(t, follow, func(r *replay.CaptureRequest) { r.At = test.at })
			if err != nil {
				t.Fatal(err)
			}
			if kept := slices.Contains(filesBelow(t, output, replay.PyPIName), followerFile); kept != test.kept || strings.Contains(string(readFile(t, filepath.Join(output, globVersions))), globFollower) != test.kept {
				t.Errorf("the later version is recorded: %t", kept)
			}
		})
	}
}

// filesBelow lists the files in a part of a case by their path in the case.
func filesBelow(t *testing.T, directory, part string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(filepath.Join(directory, part), func(path string, entry os.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil || entry.IsDir() {
			return err
		}
		name, err := filepath.Rel(directory, path)
		found = append(found, filepath.ToSlash(name))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(found)
	return found
}
