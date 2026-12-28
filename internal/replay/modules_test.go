package replay_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	moduleCase       = "module-patch"
	replacedCase     = "module-replaced-within-hours"
	vulnerableCase   = "module-with-a-new-vulnerability"
	unbuiltCase      = "module-raises-a-module-that-is-not-built"
	mappedModuleCase = "module-on-another-host-the-policy-names"
	quill            = "github.com/acme-example/quill"
	quillFiles       = "go/proxy/" + quill + "/@v/"
	otherHashes      = quill + " v1.4.1 h1:" + oneHash + "\n" + quill + " v1.4.1/go.mod h1:" + oneHash + "\n"
	oneHash          = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	stateOfTheData   = "go/vulnerabilities/index/db.json"
	listOfModules    = "go/vulnerabilities/index/modules.json"
	knownEntry       = "go/vulnerabilities/ID/GO-0000-0002.json"
	afterTheCase     = "2026-05-21T00:00:00Z"
	latestOfQuill    = "go/proxy/" + quill + "/@latest"
	latestIsTheNew   = `{"Version": "v1.4.3", "Time": "2026-05-01T09:30:00Z"}`
)

var (
	noVersions      = change{file: quillFiles + "list", replacement: "\n"}
	movedBase       = change{replay.CaseName, "base: {name: main,", "base: {name: main, moved_to: " + laterBase + ","}
	movedModuleFile = change{file: replay.MovedName + "/go.mod", replacement: "module github.com/acme/other\n"}
)

// change is one edit of a copied case: a text replaced in a file, a file
// written if old is empty, or removed if the replacement is empty too.
type change struct{ file, old, replacement string }

func (c change) apply(t *testing.T, directory string) {
	t.Helper()
	path := filepath.Join(directory, c.file)
	switch {
	case c.old != "":
		edit(t, path, c.old, c.replacement)
	case c.replacement != "":
		write(t, path, c.replacement)
	default:
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAModuleCaseRecordsExactlyWhatTheServicesAreAsked(t *testing.T) {
	t.Parallel()

	sums := func(t *testing.T, name string) string {
		t.Helper()
		return string(readFile(t, filepath.Join(syntheticCases, name, "go/sums")))
	}
	for name, test := range map[string]struct {
		from    string
		changes []change
		want    []string
	}{
		"date of the version not recorded":                   {moduleCase, []change{{file: quillFiles + "v1.4.3.info"}}, []string{quillFiles + "v1.4.3.info is asked for and not there"}},
		"go.mod of the old version not recorded":             {moduleCase, []change{{file: quillFiles + "v1.4.2.mod"}}, []string{quillFiles + "v1.4.2.mod is asked for and not there"}},
		"list of versions not recorded":                      {moduleCase, []change{{file: quillFiles + "list"}}, []string{quillFiles + "list is asked for and not there"}},
		"state of the vulnerability data not recorded":       {moduleCase, []change{{file: stateOfTheData}}, []string{stateOfTheData + " is asked for and not there"}},
		"vulnerability not recorded":                         {vulnerableCase, []change{{file: knownEntry}}, []string{knownEntry + " is asked for and not there"}},
		"hashes not recorded":                                {replacedCase, []change{{"go/sums", sums(t, moduleCase), ""}}, []string{"go/sums has no hashes of " + quill + "@v1.4.3"}},
		"go.mod nobody reads":                                {moduleCase, []change{{file: quillFiles + "v1.4.1.mod", replacement: "module " + quill + "\n"}}, []string{"nothing asks for " + quillFiles + "v1.4.1.mod"}},
		"hashes nobody looks up":                             {moduleCase, []change{{"go/sums", quill + " v1.4.3 ", otherHashes + quill + " v1.4.3 "}}, []string{"nothing asks for the hashes of " + quill + "@v1.4.1 in go/sums"}},
		"vulnerability nobody opens":                         {moduleCase, []change{{file: "go/vulnerabilities/ID/GO-0000-0009.json", replacement: `{"id": "GO-0000-0009", "modified": "2026-03-01T00:00:00Z"}`}}, []string{"nothing asks for go/vulnerabilities/ID/GO-0000-0009.json"}},
		"sightings of a version the change does not move to": {moduleCase, []change{{replay.CaseName, "version: v1.4.3", "version: v1.4.9"}}, []string{"the change does not move to " + quill + " v1.4.9"}},
		"latest version not recorded":                        {moduleCase, []change{noVersions}, []string{latestOfQuill + " is asked for and not there"}},
		"latest version nobody asks for":                     {moduleCase, []change{{file: latestOfQuill, replacement: latestIsTheNew}}, []string{"nothing asks for " + latestOfQuill}},
		"merge not known, date of the version not recorded":  {moduleCase, []change{movedBase, movedModuleFile, {file: quillFiles + "v1.4.3.info"}}, []string{quillFiles + "v1.4.3.info is asked for and not there"}},
		"merge not known, state of the data not recorded":    {moduleCase, []change{movedBase, movedModuleFile, {file: stateOfTheData}}, []string{stateOfTheData + " is asked for and not there"}},
		"merge not known, go.mod nobody reads":               {moduleCase, []change{movedBase, movedModuleFile, {file: quillFiles + "v1.4.1.mod", replacement: "module " + quill + "\n"}}, []string{"nothing asks for " + quillFiles + "v1.4.1.mod"}},
		"merge not known, sightings of another version":      {moduleCase, []change{movedBase, movedModuleFile, {replay.CaseName, "version: v1.4.3", "version: v1.4.9"}}, []string{"the change does not move to " + quill + " v1.4.9"}},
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
			_, err = replay.Rehearse(t.Context(), loaded, syntheticPolicy(t))
			if !errors.Is(err, replay.ErrCase) {
				t.Fatalf("error = %v", err)
			}
			for _, want := range test.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %v, want %q", err, want)
				}
			}
		})
	}
}

// TestAModuleCaseReplaysWhereTheStrictChecksCouldBeSkipped replays complete
// cases on the two paths that once went unchecked or could not be recorded: a
// base that moved so that the merge is not known, where the release notes are
// the only thing nobody reads, and a module without a tagged version, whose
// latest version the proxy names.
func TestAModuleCaseReplaysWhereTheStrictChecksCouldBeSkipped(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		changes []change
		want    []policy.Code
	}{
		"merge not known":   {[]change{movedBase, movedModuleFile}, []policy.Code{policy.BaseChanged}},
		"no tagged version": {[]change{noVersions, {file: latestOfQuill, replacement: latestIsTheNew}}, []policy.Code{policy.TagsUnlisted}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, moduleCase)
			for _, change := range test.changes {
				change.apply(t, directory)
			}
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

func TestLoadRefusesServiceFilesThatNoServiceHasOrThatAreFromLater(t *testing.T) {
	t.Parallel()

	const lineOfContent = quill + " v1.4.3 h1:"
	for name, test := range map[string]struct {
		from   string
		change change
		want   string
	}{
		"version dated after the case":       {moduleCase, change{quillFiles + "v1.4.3.info", "2026-05-01T09:30:00Z", afterTheCase}, quillFiles + "v1.4.3.info: has a date after as_of"},
		"date of a version that is no JSON":  {moduleCase, change{file: quillFiles + "v1.4.3.info", replacement: "soon"}, quillFiles + "v1.4.3.info: invalid character"},
		"vulnerability data from later":      {moduleCase, change{stateOfTheData, "2026-03-01T00:00:00Z", afterTheCase}, stateOfTheData + ": has a date after as_of"},
		"vulnerability data that is no JSON": {moduleCase, change{file: stateOfTheData, replacement: "[]"}, stateOfTheData + ": json:"},
		"listed vulnerability from later":    {moduleCase, change{listOfModules, "2026-03-01T00:00:00Z", afterTheCase}, listOfModules + ": has a date after as_of"},
		"list of modules that is no JSON":    {moduleCase, change{file: listOfModules, replacement: "{}"}, listOfModules + ": json:"},
		"vulnerability from later":           {vulnerableCase, change{knownEntry, "2026-05-15T00:00:00Z", afterTheCase}, knownEntry + ": has a date after as_of"},
		"file of no service":                 {moduleCase, change{file: "go/notes.txt", replacement: "x"}, "go/notes.txt: does not belong to a case"},
		"content of a version":               {moduleCase, change{file: quillFiles + "v1.4.3.zip", replacement: "x"}, "v1.4.3.zip: does not belong to a case"},
		"latest version from later":          {moduleCase, change{file: latestOfQuill, replacement: `{"Version": "v1.4.3", "Time": "` + afterTheCase + `"}`}, "@latest: has a date after as_of"},
		"latest version that is no JSON":     {moduleCase, change{file: latestOfQuill, replacement: "soon"}, "@latest: invalid character"},
		"latest version of no module path":   {moduleCase, change{file: "go/proxy/github.com/Acme/quill/@latest", replacement: "{}"}, "@latest: does not belong to a case"},
		"vulnerability withdrawn later":      {vulnerableCase, change{knownEntry, `"modified": "2026-05-15T00:00:00Z",`, `"modified": "2026-05-15T00:00:00Z", "withdrawn": "` + afterTheCase + `",`}, knownEntry + ": has a date after as_of"},
		"go.mod of no version":               {moduleCase, change{file: quillFiles + "latest.mod", replacement: "x"}, "latest.mod: is of no version of the module"},
		"module path that is not escaped":    {moduleCase, change{file: "go/proxy/github.com/Acme/quill/@v/list", replacement: "x"}, "/@v/list: does not belong to a case"},
		"vulnerability in a directory":       {moduleCase, change{file: "go/vulnerabilities/ID/a/b.json", replacement: "{}"}, "ID/a/b.json: does not belong to a case"},
		"another index":                      {moduleCase, change{file: "go/vulnerabilities/index/vulns.json", replacement: "[]"}, "index/vulns.json: does not belong to a case"},
		"hashes without a last line break":   {moduleCase, change{file: "go/sums", replacement: lineOfContent + oneHash}, "go/sums: does not end with a line break"},
		"line that is no checksum":           {moduleCase, change{"go/sums", lineOfContent, quill + " v1.4.3 extra h1:"}, "go/sums: has a line that is not a checksum"},
		"hash of another kind":               {moduleCase, change{"go/sums", lineOfContent, quill + " v1.4.3 h2:"}, "go/sums: has a line that is not a checksum"},
		"hash of no version":                 {moduleCase, change{"go/sums", lineOfContent, quill + " latest h1:"}, "go/sums: has a line that is not a checksum"},
		"hash listed twice":                  {moduleCase, change{"go/sums", lineOfContent, lineOfContent + oneHash + "\n" + lineOfContent}, "go/sums: lists " + quill + " v1.4.3 twice"},
		"hash of the content alone":          {moduleCase, change{"go/sums", quill + " v1.4.3/go.mod h1:", quill + " v1.4.4 h1:"}, "go/sums: needs the hash of the content and of the go.mod file of " + quill},
		"module that says what it serves":    {moduleCase, change{replay.CaseName, "version: v1.4.3", "version: v1.4.3\n    availability: available"}, "only package, version, digest and sightings can be set"},
		"module with other tags":             {moduleCase, change{replay.CaseName, "version: v1.4.3", "version: v1.4.3\n    tags: [{tag: v1.4.4}]"}, "only package, version, digest and sightings can be set"},
		"module without a version":           {moduleCase, change{replay.CaseName, "    version: v1.4.3\n", ""}, "a Go module needs package and version"},
		"services of a change of no module":  {plainCase, change{file: "go/sums", replacement: otherHashes}, "go is only for a change of go.mod or go.sum"},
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

func TestWhatTheServicesSaidIsPartOfTheDigestOfACase(t *testing.T) {
	t.Parallel()

	directory := copyCase(t, moduleCase)
	recorded, err := replay.Load(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	edit(t, filepath.Join(directory, quillFiles+"list"), "v1.3.0\n", "")
	changed, err := replay.Load(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	if recorded.Digest == changed.Digest {
		t.Error("another list of versions leaves the digest as it was")
	}
}

// TestAPolicyWithoutARuleForModulesAsksNoService replays a module case under
// a policy that does not allow Go modules in its repository. Production then
// asks none of the services, so nothing the case records of them is missed.
func TestAPolicyWithoutARuleForModulesAsksNoService(t *testing.T) {
	t.Parallel()

	withoutModules := policyWith(t, "repositories: [acme/ledger]", "repositories: [acme/other]")
	recorded, err := replay.Load(t.Context(), filepath.Join(syntheticCases, moduleCase))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replay.Rehearse(t.Context(), recorded, withoutModules); err == nil || strings.Contains(err.Error(), "go/") || strings.Contains(err.Error(), "does not move to") ||
		!strings.Contains(err.Error(), "nothing asks for the release notes of acme-example/quill v1.4.3") {
		t.Errorf("without being told that the policy is another one: %v", err)
	}
	rehearsal, err := replay.RehearseUnderAnotherPolicy(t.Context(), recorded, withoutModules)
	if err != nil {
		t.Fatal(err)
	}
	if codes := rehearsal.Codes(); !slices.Equal(codes, []policy.Code{policy.NoUpdate, policy.PackageFile, policy.UnexpectedChange}) || rehearsal.CodeOutcome() != policy.NeedsPerson || rehearsal.CodeAsExpected() || len(rehearsal.Unused) != 1 {
		t.Errorf("codes = %v, outcome = %s, unused = %+v", codes, rehearsal.CodeOutcome(), rehearsal.Unused)
	}
	if len(rehearsal.Snapshot.Updates) != 0 {
		t.Errorf("updates = %+v", rehearsal.Snapshot.Updates)
	}
}

func TestAModuleCaseShowsWhatTheServicesSaid(t *testing.T) {
	t.Parallel()

	rehearsal := synthetic(t, replacedCase)[0]
	if len(rehearsal.Snapshot.Updates) != 1 {
		t.Fatalf("updates = %+v", rehearsal.Snapshot.Updates)
	}
	update := rehearsal.Snapshot.Updates[0]
	release := update.Release
	if update.Datasource != facts.Go || update.Package != quill || update.OldVersion != "v1.4.2" || update.NewVersion != "v1.4.3" || release.Content != facts.ContentMatches || release.ServedDigest != update.NewDigest {
		t.Errorf("update = %+v", update)
	}
	if release.ClaimedAt == nil || release.ClaimedAt.Format("2006-01-02T15:04") != "2026-05-01T09:30" || release.SupersededBy != "v1.4.4" || !release.CheckedAt.Equal(rehearsal.Case.AsOf) ||
		release.FirstSeenAt.Format("2006-01-02") != "2026-05-02" {
		t.Errorf("release = %+v", release)
	}
	advisories := rehearsal.Snapshot.Advisories
	if advisories == nil || len(advisories.Updates) != 1 || advisories.Updates[0].Unscanned != "" || !advisories.Updates[0].ScannedAt.Equal(rehearsal.Case.AsOf) {
		t.Errorf("advisories = %+v", advisories)
	}
	if notes := rehearsal.Material.ReleaseNotes; len(notes) != 1 || notes[0].URL != "https://github.com/acme-example/quill/releases/tag/v1.4.3" {
		t.Errorf("notes = %+v", notes)
	}
}

// TestAMigrationElsewhereNeedsTheLineThatShowsIt lets a reviewer approve a
// module whose notes name a migration of a store that is not in use. The files
// of the module and the import are shown to it, but only the call that opens
// the store says which one it is.
func TestAMigrationElsewhereNeedsTheLineThatShowsIt(t *testing.T) {
	t.Parallel()

	const note = "https://github.com/acme-example/quill/releases/tag/v1.5.0"
	rehearsal := synthetic(t, "fine-module-migration-of-another-store")[0]
	for name, test := range map[string]struct {
		source, shows string
		merges        bool
	}{
		"requirement in go.mod":         {"go.mod:5", "require " + quill + " v1.5.0", false},
		"hash of the content in go.sum": {"go.sum:1", quill + " v1.5.0 h1:", false},
		"hash of its go.mod in go.sum":  {"go.sum:2", quill + " v1.5.0/go.mod h1:", false},
		"import":                        {"cmd/ledger/main.go:7", `"` + quill + `"`, false},
		"call that opens the store":     {"cmd/ledger/main.go:11", `quill.Open("postgres"`, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			shown := slices.ContainsFunc(rehearsal.Material.Mentions, func(mention review.Mention) bool {
				return fmt.Sprintf("%s:%d", mention.Path, mention.Line) == test.source && strings.Contains(mention.Text, test.shows)
			})
			if !shown {
				t.Fatalf("%s is not shown with %s", test.source, test.shows)
			}
			reviewer := reviewerFunc(func(ctx context.Context, assignment review.Assignment) ([]byte, error) {
				document, err := approving(ctx, assignment)
				if err != nil {
					return nil, err
				}
				var report review.Report
				if err := json.Unmarshal(document, &report); err != nil {
					return nil, err
				}
				report.Answers[review.Migrations] = review.Answer{Reply: review.NotHere, Claims: []review.Claim{{Text: "The store is another one.", Sources: []string{note, test.source}}}}
				return json.Marshal(report)
			})
			entry := play(t, reviewer, 1, rehearsal).Cases[0].Reviews[0]
			refused := entry.Answer == replay.AnswerInvalid && strings.Contains(entry.Problem, string(review.UnsupportedMerge))
			if entry.Merges != test.merges || refused == test.merges {
				t.Errorf("review = %+v", entry)
			}
		})
	}
}

func TestAReviewerIsToldWhichModuleIsNotBuilt(t *testing.T) {
	t.Parallel()

	rehearsal := synthetic(t, unbuiltCase)[0]
	updates, unbuilt := rehearsal.Snapshot.Updates, rehearsal.Material.Unbuilt
	if len(updates) != 2 || len(unbuilt) != 1 {
		t.Fatalf("updates = %+v, unbuilt = %v", updates, unbuilt)
	}
	if update := updates[unbuilt[0]-1]; update.Package != "github.com/acme-example/nib" || !update.NotBuilt {
		t.Errorf("not built = %+v", update)
	}
	if text := bundleText(t, rehearsal); !strings.Contains(text, "These only take part in choosing versions") {
		t.Error("no prompt says that a module is not built")
	}
}

// TestTheGoCommandSelectsWhatTheModuleCasesMoveTo lets the real go command
// read every synthetic case in which the replay finds a module update: the
// repository of the case, with the proxy of the case and nothing else. It has
// to select the version each update moves to, and to find in go.sum the hash
// of every go.mod file it reads, so the cases describe builds that exist.
// Where the case lists a .mod or .info file of the proxy as absent, the go
// command has to fail for want of one of those it lists.
func TestTheGoCommandSelectsWhatTheModuleCasesMoveTo(t *testing.T) {
	t.Parallel()

	judged := 0
	for _, rehearsal := range synthetic(t) {
		directory := filepath.Join(syntheticCases, rehearsal.Case.Name)
		moves := slices.ContainsFunc(rehearsal.Snapshot.Updates, func(update facts.Update) bool { return update.Datasource == facts.Go })
		if _, err := os.Stat(filepath.Join(directory, "go/proxy")); err != nil || !moves && len(filesTheGoCommandMisses(rehearsal)) == 0 {
			continue
		}
		judged++
		t.Run(rehearsal.Case.Name, func(t *testing.T) {
			t.Parallel()
			judgeWithTheGoCommand(t, rehearsal, directory)
		})
	}
	if judged == 0 {
		t.Error("no synthetic case records a module proxy")
	}
}

// proxyWithDates copies the proxy of a case and adds what only the go command
// asks for: the .info file of a version that does not move. peephole does not
// ask for its date, so no case may record it. A file the case lists as absent
// stays absent.
func proxyWithDates(t *testing.T, proxy string, absent []string) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.CopyFS(directory, os.DirFS(proxy)); err != nil {
		t.Fatal(err)
	}
	var undated []string
	err := filepath.WalkDir(directory, func(path string, _ fs.DirEntry, err error) error {
		if version, isModuleFile := strings.CutSuffix(path, ".mod"); isModuleFile {
			relative, outside := filepath.Rel(directory, version+".info")
			if outside != nil {
				return outside
			}
			if _, missing := os.Stat(version + ".info"); missing != nil && !slices.Contains(absent, "go/proxy/"+filepath.ToSlash(relative)) {
				undated = append(undated, version)
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range undated {
		write(t, version+".info", fmt.Sprintf(`{"Version": %q}`, filepath.Base(version)))
	}
	return directory
}

// TestTheGoCommandJudgesACaseWithAnAbsenceItDoesNotNotice lists paths as
// absent that peephole asks for and the go command does not need.
func TestTheGoCommandJudgesACaseWithAnAbsenceItDoesNotNotice(t *testing.T) {
	t.Parallel()

	for name, changes := range map[string][]change{
		"list of versions": {{file: quillFiles + "list"}, listing("not_found", quillFiles+"list")},
		"latest version":   {noVersions, listing("not_found", latestOfQuill)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, moduleCase)
			for _, change := range changes {
				change.apply(t, directory)
			}
			judgeWithTheGoCommand(t, rehearse(t, syntheticPolicy(t), filepath.Dir(directory))[0], directory)
		})
	}
}

// filesTheGoCommandMisses are the absent files of the proxy that go list -m all
// reads. It asks for no list of versions and for no latest version.
func filesTheGoCommandMisses(rehearsal *replay.Rehearsal) []string {
	return slices.DeleteFunc(slices.Concat(rehearsal.Case.NotFound, rehearsal.Case.NoAnswer), func(path string) bool {
		return !strings.HasPrefix(path, "go/proxy/") || !strings.HasSuffix(path, ".mod") && !strings.HasSuffix(path, ".info")
	})
}

func judgeWithTheGoCommand(t *testing.T, rehearsal *replay.Rehearsal, directory string) {
	t.Helper()
	proxy, err := filepath.Abs(filepath.Join(directory, "go/proxy"))
	if err != nil {
		t.Fatal(err)
	}
	missed := filesTheGoCommandMisses(rehearsal)
	selected, err := selectedBy(t, filepath.Join(directory, "files"), proxy, missed)
	if len(missed) > 0 {
		if err == nil || !slices.ContainsFunc(missed, func(path string) bool { return strings.Contains(err.Error(), strings.TrimPrefix(path, "go/proxy/")) }) {
			t.Errorf("the go command does without %v: %v", missed, err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, update := range rehearsal.Snapshot.Updates {
		if update.Datasource == facts.Go && selected[update.Package] != update.NewVersion {
			t.Errorf("the go command selects %s %s, and the replay says %s", update.Package, selected[update.Package], update.NewVersion)
		}
	}
	if len(selected) == 0 {
		t.Error("the go command selects no module")
	}
}

// selectedBy returns the version of every module the go command selects for a
// copy of a repository. It reaches nothing but the proxy in the directory, and
// it changes neither go.mod nor go.sum.
func selectedBy(t *testing.T, repository, proxy string, absent []string) (map[string]string, error) {
	t.Helper()
	directory := t.TempDir()
	if err := os.CopyFS(directory, os.DirFS(repository)); err != nil {
		return nil, err
	}
	command := exec.CommandContext(context.WithoutCancel(t.Context()), "go", "list", "-mod=readonly", "-m", "all")
	command.Dir = directory
	command.Env = append(os.Environ(),
		"GOENV=off", "GOPROXY=file://"+proxyWithDates(t, proxy, absent), "GOSUMDB=off", "GONOPROXY=none", "GOPRIVATE=", "GOFLAGS=-modcacherw", "GOWORK=off", "GOTOOLCHAIN=local", "GO111MODULE=on",
		"GOMODCACHE="+t.TempDir())
	output, err := command.Output()
	var failed *exec.ExitError
	if errors.As(err, &failed) {
		return nil, fmt.Errorf("go list: %s", failed.Stderr)
	}
	selected := map[string]string{}
	for line := range strings.Lines(string(output)) {
		if path, version, found := strings.Cut(strings.TrimSpace(line), " "); found {
			selected[path] = version
		}
	}
	return selected, err
}
