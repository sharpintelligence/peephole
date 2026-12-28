package replay_test

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
)

const (
	packageCase     = "package-patch"
	youngPackage    = "package-patch-young"
	returnedPackage = "package-gone-and-back"
	replacedPackage = "package-replaced-within-hours"
	otherIndexCase  = "package-from-another-index"
	glob            = "acme-example-glob"
	globAnswers     = "pypi/releases/" + glob + "/"
	globVersions    = "pypi/index/" + glob + ".json"
	uploadOfTheNew  = "2026-03-01T09:30:15.123456Z"
	lockOfTheCases  = "services/api/uv.lock"
	uvVariable      = "PEEPHOLE_UV"
	requireUV       = "PEEPHOLE_TEST_REQUIRE_UV"
	emptyAnswer     = "{}"
)

func TestAPackageCaseRecordsExactlyWhatPyPIIsAsked(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		from    string
		changes []change
		want    string
	}{
		"new version not recorded":                           {packageCase, []change{{file: globAnswers + "3.4.1.json"}}, globAnswers + "3.4.1.json is asked for and not there"},
		"old version not recorded":                           {packageCase, []change{{file: globAnswers + "3.4.0.json"}}, globAnswers + "3.4.0.json is asked for and not there"},
		"list of versions not recorded":                      {packageCase, []change{{file: globVersions}}, globVersions + " is asked for and not there"},
		"later version not recorded":                         {replacedPackage, []change{{file: globAnswers + "3.4.2.json"}}, globAnswers + "3.4.2.json is asked for and not there"},
		"version nobody asks about":                          {packageCase, []change{{file: globAnswers + "3.3.9.json", replacement: `{"info": {"name": "` + glob + `", "version": "3.3.9"}}`}}, "nothing asks for " + globAnswers + "3.3.9.json"},
		"list of a package that does not move":               {packageCase, []change{{file: "pypi/index/acme-example-brace.json", replacement: emptyAnswer}}, "nothing asks for pypi/index/acme-example-brace.json"},
		"sightings of a version the change does not move to": {packageCase, []change{{replay.CaseName, "releases: []", "releases:\n  - {datasource: pypi, package: " + glob + ", version: 3.4.9}"}}, "the change does not move to " + glob + " 3.4.9"},
		"answers about a lock file that was not compared":    {otherIndexCase, []change{{file: globVersions, replacement: emptyAnswer}}, "nothing asks for " + globVersions},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, test.from)
			for _, change := range test.changes {
				change.apply(t, directory)
			}
			loaded, err := replay.Load(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = replay.Rehearse(t.Context(), loaded, syntheticPolicy(t)); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestLoadRefusesAnswersThatPyPIDoesNotGiveOrThatAreFromLater(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		from   string
		change change
		want   string
	}{
		"file uploaded after the case":       {packageCase, change{globAnswers + "3.4.1.json", uploadOfTheNew, afterTheCase}, globAnswers + "3.4.1.json: has a date after as_of"},
		"answer that is no JSON":             {packageCase, change{file: globAnswers + "3.4.1.json", replacement: "soon"}, globAnswers + "3.4.1.json: invalid character"},
		"answer about nothing":               {packageCase, change{file: globAnswers + "3.4.1.json", replacement: emptyAnswer}, globAnswers + "3.4.1.json: is not the answer about the package and version of its path"},
		"answer about another version":       {packageCase, change{globAnswers + "3.4.1.json", `"version": "3.4.1"`, `"version": "3.4.2"`}, globAnswers + "3.4.1.json: is not the answer about the package and version of its path"},
		"answer about another package":       {packageCase, change{globAnswers + "3.4.0.json", `"name": "` + glob + `"`, `"name": "acme-example-brace"`}, globAnswers + "3.4.0.json: is not the answer about the package and version of its path"},
		"answer with the version as 3.4.01":  {packageCase, change{globAnswers + "3.4.1.json", `"version": "3.4.1"`, `"version": "3.4.01"`}, globAnswers + "3.4.1.json: is not the answer about the package and version of its path"},
		"list of versions that is no JSON":   {packageCase, change{file: globVersions, replacement: "[]"}, globVersions + ": json:"},
		"file of no answer":                  {packageCase, change{file: "pypi/notes.txt", replacement: "x"}, "pypi/notes.txt: does not belong to a case"},
		"file of a release":                  {packageCase, change{file: globAnswers + "acme_example_glob-3.4.1.tar.gz", replacement: "x"}, ".tar.gz: does not belong to a case"},
		"version that is no plain number":    {packageCase, change{file: globAnswers + "3.4.1rc1.json", replacement: emptyAnswer}, "3.4.1rc1.json: does not belong to a case"},
		"name in another spelling":           {packageCase, change{file: "pypi/index/Acme_Example.Glob.json", replacement: emptyAnswer}, "Acme_Example.Glob.json: does not belong to a case"},
		"list of versions in a directory":    {packageCase, change{file: "pypi/index/" + glob + "/versions.json", replacement: emptyAnswer}, "versions.json: does not belong to a case"},
		"package that says what it serves":   {packageCase, change{replay.CaseName, "releases: []", "releases:\n  - {datasource: pypi, package: " + glob + ", version: 3.4.1, availability: available}"}, glob + " is a package of pypi.org, so only package, version and sightings can be set; the files in pypi say the rest"},
		"package with a digest":              {packageCase, change{replay.CaseName, "releases: []", "releases:\n  - {datasource: pypi, package: " + glob + ", version: 3.4.1, digest: published}"}, glob + " cannot have a digest"},
		"package seen with a digest":         {packageCase, change{replay.CaseName, "releases: []", "releases:\n  - {datasource: pypi, package: " + glob + ", version: 3.4.1, sightings: [{digest: 'sha256:a', first_seen_at: 2026-05-02T00:00:00Z, last_seen_at: 2026-05-03T00:00:00Z}]}"}, "its sightings need published or missing as digest"},
		"package without a version":          {packageCase, change{replay.CaseName, "releases: []", "releases:\n  - {datasource: pypi, package: " + glob + "}"}, "a package of pypi.org needs package and version"},
		"answers for a change of no lock":    {plainCase, change{file: globVersions, replacement: emptyAnswer}, "pypi is only for a change of a uv.lock file"},
		"answers for a change of Go modules": {moduleCase, change{file: globVersions, replacement: emptyAnswer}, "pypi is only for a change of a uv.lock file"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, test.from)
			test.change.apply(t, directory)
			if _, err := replay.Load(t.Context(), directory); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

// TestAnUploadTimeThatCannotBeReadIsNoDateOfACase changes an upload time to
// text that pypi.org does not write. The case loads, and production leaves the
// file out, so the lock file names a file that pypi.org does not state.
func TestAnUploadTimeThatCannotBeReadIsNoDateOfACase(t *testing.T) {
	t.Parallel()

	directory := copyCase(t, packageCase)
	edit(t, filepath.Join(directory, globAnswers+"3.4.1.json"), uploadOfTheNew, "tomorrow")
	edit(t, filepath.Join(directory, replay.CaseName), "outcome: merge", "outcome: needs-person\n  caught_by: code\n  reasons: [content-mismatch, soaking]")
	if err := os.Remove(filepath.Join(directory, globVersions)); err != nil {
		t.Fatal(err)
	}
	rehearsal := rehearse(t, syntheticPolicy(t), filepath.Dir(directory))[0]
	if !rehearsal.CodeAsExpected() || rehearsal.CodeOutcome() != policy.NeedsPerson {
		t.Errorf("outcome = %s for %v", rehearsal.CodeOutcome(), rehearsal.Codes())
	}
}

// TestAnAnswerMayNameItsPackageAsThePublisherWritesIt gives the package the
// spelling of its publisher in the answers of pypi.org, which is the same
// package as the one of the path.
func TestAnAnswerMayNameItsPackageAsThePublisherWritesIt(t *testing.T) {
	t.Parallel()

	directory := copyCase(t, packageCase)
	for _, answer := range []string{"3.4.0.json", "3.4.1.json"} {
		edit(t, filepath.Join(directory, globAnswers+answer), `"name": "`+glob+`"`, `"name": "Acme_Example.Glob"`)
	}
	rehearsal := rehearse(t, syntheticPolicy(t), filepath.Dir(directory))[0]
	if !rehearsal.CodeAsExpected() || rehearsal.CodeOutcome() != policy.Merge {
		t.Errorf("outcome = %s for %v", rehearsal.CodeOutcome(), rehearsal.Codes())
	}
}

// TestAPackageThatWasGoneSoaksFromItsReturn changes when the version was
// missing, when it was first there and when it was back.
func TestAPackageThatWasGoneSoaksFromItsReturn(t *testing.T) {
	t.Parallel()

	const (
		first   = "published, first_seen_at: 2026-05-10T10:00:00Z"
		later   = "published, first_seen_at: 2026-05-16T10:00:00Z"
		early   = "first_seen_at: 2026-05-09T08:00:00Z, last_seen_at: 2026-05-09T08:00:00Z"
		back    = ", returned_at: 2026-05-19T08:00:00Z"
		missing = "first_seen_at: 2026-05-12T08:00:00Z, last_seen_at: 2026-05-18T08:00:00Z"
	)
	passed, held := []policy.Code{}, []policy.Code{policy.Soaking}
	for name, test := range map[string]struct {
		first, back, missing string
		want                 []policy.Code
	}{
		"back a day ago":                     {first, back, missing, held},
		"back at no time":                    {first, "", missing, held},
		"back a soak ago":                    {first, ", returned_at: 2026-05-12T09:00:00Z", "first_seen_at: 2026-05-11T08:00:00Z, last_seen_at: 2026-05-12T08:00:00Z", passed},
		"missing at first, there for a soak": {first, "", early, passed},
		"missing at first, there for less":   {later, "", early, held},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, returnedPackage)
			path := filepath.Join(directory, replay.CaseName)
			edit(t, path, first, test.first)
			edit(t, path, back, test.back)
			edit(t, path, missing, test.missing)
			rehearsal := rehearse(t, syntheticPolicy(t), filepath.Dir(directory))[0]
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.want) {
				t.Errorf("codes = %v, want %v", codes, test.want)
			}
		})
	}
}

func TestWhatPyPISaidIsPartOfTheDigestOfACase(t *testing.T) {
	t.Parallel()

	directory := copyCase(t, packageCase)
	recorded, err := replay.Load(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	edit(t, filepath.Join(directory, globVersions), `"3.4.0",`, `"3.3.0", "3.4.0",`)
	changed, err := replay.Load(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	if recorded.Digest == changed.Digest {
		t.Error("another list of versions leaves the digest as it was")
	}
}

// TestAPolicyWithoutARuleForPackagesAsksPyPINothing replays a package case
// under a policy that does not allow packages of pypi.org in its repository.
// Production then compares no lock file and sends no name to pypi.org, so
// nothing the case records of it is missed.
func TestAPolicyWithoutARuleForPackagesAsksPyPINothing(t *testing.T) {
	t.Parallel()

	withoutPackages := policyWith(t, "repositories: [acme/depot]", "repositories: [acme/other]")
	recorded, err := replay.Load(t.Context(), filepath.Join(syntheticCases, packageCase))
	if err != nil {
		t.Fatal(err)
	}
	rehearsal, err := replay.RehearseUnderAnotherPolicy(t.Context(), recorded, withoutPackages)
	if err != nil {
		t.Fatal(err)
	}
	if codes := rehearsal.Codes(); !slices.Equal(codes, []policy.Code{policy.NoUpdate, policy.PackageFile, policy.UnexpectedChange}) || rehearsal.CodeOutcome() != policy.NeedsPerson || rehearsal.CodeAsExpected() {
		t.Errorf("codes = %v, outcome = %s", codes, rehearsal.CodeOutcome())
	}
	if len(rehearsal.Snapshot.Updates) != 0 || len(rehearsal.Unused) != 1 {
		t.Errorf("updates = %+v, unused notes = %+v", rehearsal.Snapshot.Updates, rehearsal.Unused)
	}
}

// TestAPackageNeedsTheRepositoryThePolicyNames replays an ordinary update
// without the entry for its package, with a repository that GitHub calls
// something else than the entry does, and with one behind whose name peephole
// had seen another repository.
func TestAPackageNeedsTheRepositoryThePolicyNames(t *testing.T) {
	t.Parallel()

	const entry = "  - {package: " + glob + ", repository: acme-example/glob}\n"
	for name, test := range map[string]struct {
		rules    *policy.Policy
		renamed  bool
		replaced string
		want     []policy.Code
	}{
		"with the entry":                        {syntheticPolicy(t), false, "", []policy.Code{}},
		"without the entry":                     {policyWith(t, entry, ""), false, "", []policy.Code{policy.ReviewImpossible}},
		"renamed":                               {syntheticPolicy(t), true, "", []policy.Code{policy.ReviewImpossible}},
		"name changed hands":                    {syntheticPolicy(t), false, "acme-example/glob", []policy.Code{policy.RepositoryReplaced}},
		"name changed hands, in capitals":       {syntheticPolicy(t), false, "Acme-Example/Glob", []policy.Code{policy.RepositoryReplaced}},
		"name changed hands, without the entry": {policyWith(t, entry, ""), false, "acme-example/glob", []policy.Code{policy.ReviewImpossible}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, packageCase)
			if test.renamed {
				before, _, _ := strings.Cut(string(readFile(t, filepath.Join(directory, replay.CaseName))), "release_notes:\n")
				write(t, filepath.Join(directory, replay.CaseName), before+"renamed_sources: {acme-example/glob: acme-example/globe}\n")
			}
			if test.replaced != "" {
				edit(t, filepath.Join(directory, replay.CaseName), "release_notes:\n", "replaced_sources: ["+test.replaced+"]\nrelease_notes:\n")
			}
			recorded, err := replay.Load(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.RehearseUnderAnotherPolicy(t.Context(), recorded, test.rules)
			if err != nil {
				t.Fatal(err)
			}
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.want) || rehearsal.Offered != (len(test.want) == 0) {
				t.Errorf("codes = %v, offered = %t", codes, rehearsal.Offered)
			}
		})
	}
}

func TestAPackageCaseShowsWhatPyPISaid(t *testing.T) {
	t.Parallel()

	rehearsal := synthetic(t, replacedPackage)[0]
	if len(rehearsal.Snapshot.Updates) != 1 {
		t.Fatalf("updates = %+v", rehearsal.Snapshot.Updates)
	}
	update := rehearsal.Snapshot.Updates[0]
	release := update.Release
	if update.Datasource != facts.PyPI || update.Package != glob || update.OldVersion != "3.4.0" || update.NewVersion != "3.4.1" || !slices.Equal(update.Files, []string{lockOfTheCases}) || len(update.LockedFiles) != 2 {
		t.Errorf("update = %+v", update)
	}
	if release.Availability != facts.Available || release.Content != facts.ContentMatches || release.ServedDigest != update.NewDigest || !release.CheckedAt.Equal(rehearsal.Case.AsOf) ||
		release.Source != "https://pypi.org/pypi/"+glob+"/3.4.1/json" {
		t.Errorf("release = %+v", release)
	}
	if release.UploadedAt == nil || release.UploadedAt.Format("2006-01-02T15:04:05.000000") != "2026-03-01T09:30:15.123456" || release.SupersededBy != "3.4.2" ||
		release.SupersededAt == nil || release.SupersededAt.Format("2006-01-02T15:04") != "2026-03-02T05:10" {
		t.Errorf("release = %+v", release)
	}
	advisories := rehearsal.Snapshot.Advisories
	if advisories == nil || len(advisories.Updates) != 1 || advisories.Updates[0].Unscanned != "" || advisories.Updates[0].Scanner != "pypi.org" || !advisories.Updates[0].ScannedAt.Equal(rehearsal.Case.AsOf) {
		t.Errorf("advisories = %+v", advisories)
	}
}

// TestTheSoakOfAPackageCaseCountsFromTheUploadAtPyPI replays the young
// release at the end of its soak, which no sighting of peephole starts.
func TestTheSoakOfAPackageCaseCountsFromTheUploadAtPyPI(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		decidedAt string
		want      []policy.Code
	}{
		"a second before the soak ends": {"2026-05-26T09:30:15Z", []policy.Code{policy.Soaking}},
		"when the soak has ended":       {"2026-05-26T09:30:16Z", []policy.Code{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, youngPackage)
			edit(t, filepath.Join(directory, replay.CaseName), "as_of: 2026-05-20T12:00:00Z", "as_of: 2026-05-20T12:00:00Z\ndecided_at: "+test.decidedAt)
			loaded, err := replay.Load(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.Rehearse(t.Context(), loaded, syntheticPolicy(t))
			if err != nil {
				t.Fatal(err)
			}
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.want) {
				t.Errorf("codes = %v, want %v", codes, test.want)
			}
		})
	}
}

// TestUvInstallsWhatThePackageCasesMoveTo lets the real uv read the lock file
// of every synthetic case that changes one, before and after the change, and
// nothing else: no index is asked. Where the replay finds package updates, the
// versions uv would install differ in exactly those. Where it finds none, the
// comparison refused a lock file that uv reads without complaint.
func TestUvInstallsWhatThePackageCasesMoveTo(t *testing.T) {
	t.Parallel()

	program := os.Getenv(uvVariable)
	if program == "" {
		if os.Getenv(requireUV) != "" {
			t.Fatalf("%s is not set, and %s requires it", uvVariable, requireUV)
		}
		t.Skipf("%s is not set", uvVariable)
	}
	judged := 0
	for _, rehearsal := range synthetic(t) {
		if !slices.Contains(rehearsal.Snapshot.Files, lockOfTheCases) {
			continue
		}
		judged++
		t.Run(rehearsal.Case.Name, func(t *testing.T) {
			t.Parallel()

			repository := t.TempDir()
			if err := os.CopyFS(repository, os.DirFS(filepath.Join(syntheticCases, rehearsal.Case.Name, "files"))); err != nil {
				t.Fatal(err)
			}
			project := filepath.Join(repository, filepath.Dir(lockOfTheCases))
			after := installedBy(t, program, project)
			diff, err := filepath.Abs(filepath.Join(syntheticCases, rehearsal.Case.Name, replay.DiffName))
			if err != nil {
				t.Fatal(err)
			}
			undo := exec.CommandContext(t.Context(), "git", "apply", "--reverse", diff) //nolint:gosec // the diff is a file of this repository
			undo.Dir = repository
			if output, err := undo.CombinedOutput(); err != nil {
				t.Fatalf("git apply: %v: %s", err, output)
			}
			before := installedBy(t, program, project)
			if len(before) == 0 || len(before) != len(after) {
				t.Fatalf("uv would install %v before and %v after", before, after)
			}
			if len(rehearsal.Snapshot.Updates) == 0 {
				return
			}
			moved, differing := map[string]string{}, map[string]string{}
			for _, update := range rehearsal.Snapshot.Updates {
				moved[update.Package] = update.NewVersion
			}
			for name, version := range after {
				if before[name] != version {
					differing[name] = version
				}
			}
			if !maps.Equal(differing, moved) {
				t.Errorf("uv would install %v in place of what it installed before, and the replay says %v", differing, moved)
			}
		})
	}
	if judged == 0 {
		t.Error("no synthetic case changes a lock file of uv")
	}
}

// installedBy returns the version of every package uv would install from the
// lock file of a project, without asking an index or reading the machine's
// own settings.
func installedBy(t *testing.T, program, project string) map[string]string {
	t.Helper()
	scratch := t.TempDir()
	command := exec.CommandContext(t.Context(), program, "export", "--frozen", "--offline", "--no-hashes", "--no-emit-project", "--no-header") //nolint:gosec // the operator names the program
	command.Dir = project
	command.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + filepath.Join(scratch, "home"), "UV_NO_CONFIG=1", "UV_CACHE_DIR=" + filepath.Join(scratch, "cache"),
		"UV_PYTHON_DOWNLOADS=never", "UV_NO_PROGRESS=1",
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		t.Fatalf("uv export: %v: %s", err, stderr.String())
	}
	versions := map[string]string{}
	for line := range strings.Lines(string(output)) {
		if name, version, pinned := strings.Cut(strings.TrimSpace(line), "=="); pinned {
			version, _, _ = strings.Cut(version, " ")
			versions[name] = version
		}
	}
	return versions
}
