package material_test

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const recordedChangelogs = "testdata/changelogs"

func recordedChangelog(t *testing.T, project, tag string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(recordedChangelogs, project, tag+".md")) //nolint:gosec // the names are those of the recorded files
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// gitDiff lets git compare two texts and returns the runs of changed lines and
// how many lines were added and are gone.
func gitDiff(t *testing.T, before, after string) (runs, added, gone int) {
	t.Helper()
	directory := t.TempDir()
	for name, content := range map[string]string{"before": before, "after": after} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.CommandContext(t.Context(), "git", "diff", "--no-index", "--no-color", "--no-ext-diff", "--text", "--unified=0", "--", "before", "after")
	command.Dir = directory
	command.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
	output, err := command.Output()
	var failed *exec.ExitError
	if errors.As(err, &failed) && failed.ExitCode() > 1 || err != nil && failed == nil {
		t.Fatalf("git diff: %v", err)
	}
	_, hunks, _ := strings.Cut(string(output), "\n@@ ")
	for line := range strings.Lines("@@ " + hunks) {
		switch line[0] {
		case '@':
			if hunks != "" {
				runs++
			}
		case '+':
			added++
		case '-':
			gone++
		}
	}
	return runs, added, gone
}

// TestTheChangelogsOfRealProjects compares the changelog files of two projects
// that publish no releases, or not for every tag, as they are at their tags.
// github.com/jackc/pgx writes every version on top. github.com/ulikunitz/xz has
// a log in its TODO.md, edits what stands around it and does not name every
// version.
func TestTheChangelogsOfRealProjects(t *testing.T) {
	t.Parallel()

	const rewritten, unnamed, unchanged, empty = "did not only gain one run of lines", "do not name a version", "is the same at the tags of both versions", "gained no line of text besides"
	for _, test := range []struct{ project, before, after, want string }{
		{"pgx", "v5.9.0", "v5.9.1", ""},
		{"pgx", "v5.9.1", "v5.9.2", ""},
		{"pgx", "v5.9.2", "v5.10.0", ""},
		{"pgx", "v5.9.0", "v5.10.0", ""},
		{"xz", "v0.5.9", "v0.5.10", unnamed},
		{"xz", "v0.5.10", "v0.5.11", rewritten},
		{"xz", "v0.5.11", "v0.5.12", rewritten},
		{"xz", "v0.5.12", "v0.5.13", ""},
		{"xz", "v0.5.13", "v0.5.14", rewritten},
		{"xz", "v0.5.14", "v0.5.15", unchanged},
		{"xz", "v0.5.15", "v0.5.16", rewritten},
		{"xz", "v0.5.16", "v0.5.17", unnamed},
		{"xz", "v0.5.17", "v0.5.18", empty},
		{"xz", "v0.5.16", "v0.5.18", unnamed},
		{"xz", "v0.5.14", "v0.5.18", rewritten},
	} {
		t.Run(test.project+" "+test.before+" to "+test.after, func(t *testing.T) {
			t.Parallel()

			before, after := recordedChangelog(t, test.project, test.before), recordedChangelog(t, test.project, test.after)
			runs, added, gone := gitDiff(t, before, after)
			gained, _, inserted := material.InsertedRun(before, after)
			if inserted != (runs == 1 && gone == 0) || inserted && (strings.Count(gained, "\n") != added || strings.Replace(after, gained, "", 1) != before) {
				t.Errorf("inserted %t with %d lines, git has %d runs with %d lines added and %d gone", inserted, strings.Count(gained, "\n"), runs, added, gone)
			}

			module, file := map[string]string{"pgx": "github.com/jackc/pgx/v5", "xz": "github.com/ulikunitz/xz"}[test.project], map[string]string{"pgx": "CHANGELOG.md", "xz": "TODO.md"}[test.project]
			found := collectWith(t, "module_sources: [{module: "+module+", changelog: "+file+"}]", recordedAtTags(t, test.project, file), lib(module, test.before, test.after))
			if test.want != "" {
				if !strings.Contains(found.obstacles, test.want) || strings.Contains(found.obstacles, "\n") {
					t.Errorf("obstacles %q, want %q", found.obstacles, test.want)
				}
				return
			}
			if found.obstacles != "" || len(found.ReleaseNotes) != 1 {
				t.Fatalf("obstacles %q, notes %+v", found.obstacles, found.ReleaseNotes)
			}
			repository := strings.TrimSuffix(strings.TrimPrefix(module, "github.com/"), "/v5")
			want := review.ReleaseNote{Package: module, From: test.before, Version: test.after, File: file, URL: "https://github.com/" + repository + "/blob/" + test.after + "/" + file, Text: gained}
			if found.ReleaseNotes[0] != want {
				t.Errorf("note = %+v, want %+v", found.ReleaseNotes[0], want)
			}
		})
	}
}

// recordedAtTags is GitHub with every recorded file of a project at its tag,
// without any release.
func recordedAtTags(t *testing.T, project, file string) *fakeGitHub {
	t.Helper()
	repository := map[string]string{"pgx": "jackc/pgx", "xz": "ulikunitz/xz"}[project]
	paths, err := filepath.Glob(filepath.Join(recordedChangelogs, project, "v*.md"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("recorded files %q, %v", paths, err)
	}
	contents := map[string]string{}
	for _, path := range paths {
		tag := strings.TrimSuffix(filepath.Base(path), ".md")
		contents[tag] = recordedChangelog(t, project, tag)
	}
	return withChangelog(repository, file, contents)
}

// withChangelog is GitHub with a file of a repository at each of some tags,
// and with nothing but these tags.
func withChangelog(repository, file string, contents map[string]string) *fakeGitHub {
	gitHub := &fakeGitHub{objects: map[string]string{}, contents: map[string]string{}}
	for tag, content := range contents {
		name := repository + "@" + tag
		gitHub.extra = append(gitHub.extra, name)
		gitHub.objects[name] = "object of " + tag
		gitHub.contents[repository+"@object of "+tag+":"+file] = content
	}
	slices.Sort(gitHub.extra)
	return gitHub
}

// deskWith is a desk under a policy that has one list of sources, for a
// repository without files.
func deskWith(t *testing.T, sources string, gitHub *fakeGitHub, reviews *fakeStore) *material.Desk {
	t.Helper()
	rules, err := policy.Parse([]byte("version: 1\nupdate_bot: {id: 1, login: bot}\n" + sources + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	gitHub.archive = pack(t, nil)
	return &material.Desk{GitHub: gitHub, Store: reviews, Policy: rules, Sources: "digest", GitHubCom: true}
}

func collectWith(t *testing.T, sources string, gitHub *fakeGitHub, updates ...facts.Update) result {
	t.Helper()
	reviews := &fakeStore{state: missing}
	decision, err := deskWith(t, sources, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: updates, Advisories: plainScan(updates)})
	if err != nil {
		t.Fatal(err)
	}
	return resultOf(t, reviews, decision)
}

func TestOnlyOneInsertedRunOfLinesCounts(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		before, after, want string
		differs             int
	}{
		"on top":                              {"b\nc\n", "a\nb\nc\n", "a\n", 0},
		"in the middle":                       {"a\nc\n", "a\nb1\nb2\nc\n", "b1\nb2\n", 0},
		"at the end":                          {"a\n", "a\nb\n", "b\n", 0},
		"at the end, without a line ending":   {"a\n", "a\nb", "b", 0},
		"before a line without an ending":     {"b", "a\nb", "a\n", 0},
		"into an empty file":                  {"", "a\n", "a\n", 0},
		"beside a line like it":               {"a\na\n", "a\na\na\n", "a\n", 0},
		"between entries that begin the same": {"-\n1\n", "-\n2\n-\n1\n", "2\n-\n", 0},
		"the same":                            {"a\n", "a\n", "", 2},
		"a line gone":                         {"a\nb\n", "a\n", "", 2},
		"a line gone and others added":        {"a\nb\nc\n", "x\ny\na\nc\n", "", 1},
		"a line changed":                      {"a\nb\n", "a\nB\n", "", 2},
		"a line changed and one added":        {"a\nb\n", "x\na\nB\n", "", 1},
		"unreleased becomes a version":        {"# Unreleased\nfix\n", "# Unreleased\n\n# 1.0.1\nfix\n", "\n# 1.0.1\n", 0},
		"unreleased is replaced":              {"# Unreleased\nfix\n", "# 1.0.1\nfix\nmore\n", "", 1},
		"lines added in two places":           {"a\nb\nc\n", "a\nx\nb\ny\nc\n", "", 2},
		"other line endings":                  {"a\nb\n", "x\r\na\r\nb\r\n", "", 1},
		"a final line ending that appears":    {"a", "a\nb\n", "", 1},
		"everything gone":                     {"a\n", "", "", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			run, differs, inserted := material.InsertedRun(test.before, test.after)
			if run != test.want || differs != test.differs || inserted != (test.want != "") {
				t.Errorf("run %q, first difference %d, %t, want %q, %d", run, differs, inserted, test.want, test.differs)
			}
			if runs, _, gone := gitDiff(t, test.before, test.after); inserted != (runs == 1 && gone == 0) {
				t.Errorf("inserted %t, git has %d runs with %d lines gone", inserted, runs, gone)
			}
		})
	}
}

// insertedSomewhere tries every place at which lines can have been inserted.
func insertedSomewhere(before, after []string) bool {
	added := len(after) - len(before)
	for place := range len(before) + 1 {
		if added > 0 && slices.Equal(slices.Concat(before[:place], after[place:place+added], before[place:]), after) {
			return true
		}
	}
	return false
}

// TestWhatIsInsertedAnywhereIsFound invents files of a few different lines, so
// that the same line often stands beside itself.
func TestWhatIsInsertedAnywhereIsFound(t *testing.T) {
	t.Parallel()

	source := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // invented files are no secret
	lines := func(fewest, most int) []string {
		made := make([]string, fewest+source.IntN(most))
		for index := range made {
			made[index] = strconv.Itoa(source.IntN(4)) + "\n"
		}
		return made
	}
	insert := func(into []string) []string {
		return slices.Insert(slices.Clone(into), source.IntN(len(into)+1), lines(1, 5)...)
	}
	found := map[bool]int{}
	for range 5000 {
		before := lines(0, 12)
		once := insert(before)
		run, _, inserted := material.InsertedRun(strings.Join(before, ""), strings.Join(once, ""))
		if !inserted || strings.Count(run, "\n") != len(once)-len(before) {
			t.Fatalf("%q to %q: run %q, %t", before, once, run, inserted)
		}
		changed := slices.Clone(before)
		if len(changed) > 0 {
			changed[source.IntN(len(changed))] = "other\n"
		}
		for _, after := range [][]string{insert(once), insert(changed), changed, lines(0, 12)} {
			_, _, inserted := material.InsertedRun(strings.Join(before, ""), strings.Join(after, ""))
			if want := insertedSomewhere(before, after); inserted != want {
				t.Fatalf("%q to %q: inserted %t, want %t", before, after, inserted, want)
			}
			found[inserted]++
		}
	}
	if found[true] == 0 || found[false] == 0 {
		t.Errorf("only one kind of file was invented: %v", found)
	}
}

func TestAVersionIsNamedOnlyByItself(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]bool{
		"# 5.9.1 (March 22, 2026)": true, "5.9.1": true, "v5.9.1": true, "[5.9.1]": true, "release 5.9.1.": true, "5.9.1, 5.9.2": true, "pgx-5.9.1": true,
		"## 5.9.1\r\n": true, "a\n5.9.1\nb": true, "v5.9.0...v5.9.1": true, "v5.9.0..v5.9.1": true, "15.9.1 and 5.9.1": true, "5.9.1 - fixes": true, "**5.9.1**": true,
		"": false, "5.9": false, "15.9.1": false, "5.9.10": false, "5.9.1.2": false, "1.5.9.1": false, "5.9.1-rc1": false, "5.9.1+build": false, "5.9.1-1": false,
		"5.9.1rc1": false, "5.9.1.dev1": false, "5.9.1_1": false, "5.9.1~rc1": false, "5x9x1": false, "v5.9.1...v5.9.2": false, "v5.9.1..v5.9.2": false, "[5.9.2]: https://github.com/acme/lib/compare/5.9.1...5.9.2": false, "5.9.10 5.9.1-rc1 15.9.1": false,
	} {
		if got := material.NamesVersion(text, "5.9.1"); got != want {
			t.Errorf("%q names 5.9.1: %t, want %t", text, got, want)
		}
	}
}

// atTags is what a file holds at some tags.
type atTags = map[string]string

const (
	libChangelog = `module_sources: [{module: github.com/acme/lib, changelog: docs/NEWS.md}]`
	webChangelog = `release_sources: [{image: quay.io/acme/web, repository: acme/lib, changelog: docs/NEWS.md}]`
)

func TestAChangelogThatCannotBeUsedNeedsAPerson(t *testing.T) {
	t.Parallel()

	const news = "docs/NEWS.md"
	three, five := "1.2.3\nold\n", "1.2.5\nnew\n1.2.4\nnew\n1.2.3\nold\n"
	good := atTags{"v1.2.3": three, "v1.2.4": "1.2.4\nnew\n" + three, "v1.2.5": five}
	module := lib("github.com/acme/lib", "v1.2.3", "v1.2.5")
	with := func(contents map[string]string, change func(*fakeGitHub)) *fakeGitHub {
		gitHub := withChangelog("acme/lib", news, contents)
		if change != nil {
			change(gitHub)
		}
		return gitHub
	}
	failing := func(object string, err error) *fakeGitHub {
		return with(good, func(gitHub *fakeGitHub) {
			gitHub.failures = map[string]error{"file object of " + object: fmt.Errorf("read: %w", err)}
		})
	}
	for name, test := range map[string]struct {
		sources string
		update  facts.Update
		gitHub  *fakeGitHub
		want    string
	}{
		"complete":              {libChangelog, module, with(good, nil), ""},
		"complete, of an image": {webChangelog, image("quay.io/acme/web", "1.2.3", "v1.2.5"), with(good, nil), ""},
		"complete, tagged twice alike": {webChangelog, image("quay.io/acme/web", "1.2.3", "v1.2.5"), with(good, func(gitHub *fakeGitHub) {
			gitHub.extra = append(gitHub.extra, "acme/lib@1.2.3")
			gitHub.objects["acme/lib@1.2.3"] = "object of v1.2.3"
		}), ""},
		"the old tag gone":             {libChangelog, module, with(atTags{"v1.2.5": five}, nil), "no tag for exactly the old or exactly the new version, so its changelog file cannot be compared (github.com/acme/lib v1.2.5, docs/NEWS.md of 1.2.3)"},
		"the new tag gone":             {libChangelog, module, with(atTags{"v1.2.3": three, "v1.2.4": three}, nil), "docs/NEWS.md of 1.2.5"},
		"no file at the old tag":       {libChangelog, module, with(good, func(gitHub *fakeGitHub) { delete(gitHub.contents, "acme/lib@object of v1.2.3:"+news) }), "is not in the source repository at the tag of the old or of the new version (github.com/acme/lib v1.2.5, docs/NEWS.md of 1.2.3)"},
		"no file at the new tag":       {libChangelog, module, with(good, func(gitHub *fakeGitHub) { delete(gitHub.contents, "acme/lib@object of v1.2.5:"+news) }), "docs/NEWS.md of 1.2.5"},
		"the same file":                {libChangelog, module, with(atTags{"v1.2.3": five, "v1.2.5": five}, nil), "is the same at the tags of both versions, so it says nothing about the new one (github.com/acme/lib v1.2.5, docs/NEWS.md at v1.2.3 and v1.2.5)"},
		"an old line changed":          {libChangelog, module, with(atTags{"v1.2.3": three, "v1.2.5": strings.Replace(five, "old", "older", 1)}, nil), "added in more than one place (github.com/acme/lib v1.2.5, docs/NEWS.md at v1.2.3, from line 1)"},
		"the new version not named":    {libChangelog, module, with(atTags{"v1.2.3": three, "v1.2.5": "1.2.4\nnew\n" + three}, nil), "do not name a version that the update brings (github.com/acme/lib v1.2.5, docs/NEWS.md without 1.2.5)"},
		"one between not named":        {libChangelog, module, with(atTags{"v1.2.3": three, "v1.2.4": three, "v1.2.5": "1.2.5\nnew\n" + three}, nil), "docs/NEWS.md without 1.2.4"},
		"one between with a suffix":    {webChangelog, image("quay.io/acme/web", "1.2.3", "1.2.5"), with(good, func(gitHub *fakeGitHub) { gitHub.extra = append(gitHub.extra, "acme/lib@v1.2.4.1-ls5") }), "exists only with a suffix"},
		"a heading below unreleased":   {libChangelog, module, with(atTags{"v1.2.3": "# Unreleased\n\n### Added\n- breaking\n\n# 1.2.3\n", "v1.2.5": "# Unreleased\n\n# 1.2.5 - 2026-02-01\n\n### Added\n- breaking\n\n# 1.2.3\n"}, nil), "gained no line of text besides those that name a version and those that were in it before, so what changed may stand in the lines from before (github.com/acme/lib v1.2.5, docs/NEWS.md at v1.2.5)"},
		"a heading and empty sections": {libChangelog, module, with(atTags{"v1.2.3": "Unreleased\n----\n### Added\n- breaking\n", "v1.2.5": "Unreleased\n----\n### Added\n\n1.2.5\n-----\n2026-02-01\n### Added\n- breaking\n"}, nil), "gained no line of text besides"},
		"a heading and a new line":     {libChangelog, module, with(atTags{"v1.2.3": "# Unreleased\n1.2.4\nold\n", "v1.2.5": "# Unreleased\n1.2.5\nnew\n1.2.4\nnew\n1.2.4\nold\n"}, nil), ""},
		"named in the old file only":   {libChangelog, module, with(atTags{"v1.2.3": "Unreleased\n1.2.5\n" + three, "v1.2.5": "new\nUnreleased\n1.2.5\n" + three}, nil), "docs/NEWS.md without 1.2.5"},
		"a tag that a longer one ends": {webChangelog, image("quay.io/acme/web", "1.2", "1.3"), with(atTags{"v1.2": "1.2\n", "v1.3": "1.3, and 1.3.1 to come\n1.2\n", "v1.3.1": "1.3.1\n1.3\n1.2\n"}, nil), "says nothing about it (quay.io/acme/web 1.3, docs/NEWS.md for 1.3.1)"},
		"a short tag without its own":  {webChangelog, image("quay.io/acme/web", "1.2", "1.3"), with(atTags{"v1.2.0": "1.2.0\n", "v1.3.0": "1.3.0\n1.2.0\n"}, nil), "docs/NEWS.md for 1.3.0"},
		"tagged twice, differently":    {webChangelog, image("quay.io/acme/web", "1.2.3", "1.2.5"), with(good, func(gitHub *fakeGitHub) { gitHub.extra = append(gitHub.extra, "acme/lib@1.2.3") }), "a version has two tags that point to different things (quay.io/acme/web 1.2.5, docs/NEWS.md of 1.2.3)"},
		"too large":                    {libChangelog, module, failing("v1.2.5", github.ErrTooLarge), "the changelog file is too large to compare"},
		"a directory":                  {libChangelog, module, failing("v1.2.3", github.ErrNoFile), "is not a regular text file"},
		"no text":                      {libChangelog, module, with(atTags{"v1.2.3": three, "v1.2.5": "1.2.5\x00\n" + three}, nil), "is not a regular text file"},
		"another encoding":             {libChangelog, module, with(atTags{"v1.2.3": "\xe9\n", "v1.2.5": "1.2.5\n\xe9\n"}, nil), "is not a regular text file"},
		"many lines":                   {libChangelog, module, with(atTags{"v1.2.3": three, "v1.2.5": "1.2.5\n" + strings.Repeat("new line\n", 4<<10) + three}, nil), "the notes of a release are cut (github.com/acme/lib v1.2.5)\nthe release notes: it was cut to fit this prompt"},
		"too many tags":                {libChangelog, module, with(good, func(gitHub *fakeGitHub) { gitHub.failures = map[string]error{"tags": github.ErrIncomplete} }), "too many tags"},
		"a pre-release":                {libChangelog, lib("github.com/acme/lib", "v1.2.3", "v1.2.5-rc.1"), with(good, nil), "is not a plain release"},
		"private":                      {libChangelog, module, with(good, func(gitHub *fakeGitHub) { gitHub.private = map[string]bool{"acme/lib": true} }), "is not public"},
		"renamed":                      {libChangelog, module, with(good, func(gitHub *fakeGitHub) { gitHub.renamed = map[string]string{"acme/lib": "later/lib"} }), "has another name today"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			found := collectWith(t, test.sources, test.gitHub, test.update)
			if slices.ContainsFunc(test.gitHub.reads, func(read string) bool { return strings.HasPrefix(read, "release ") }) {
				t.Errorf("a release was asked for: %q", test.gitHub.reads)
			}
			if test.want == "" {
				if found.obstacles != "" || len(found.ReleaseNotes) != 1 || found.ReleaseNotes[0].Text != "1.2.5\nnew\n1.2.4\nnew\n" || found.ReleaseNotes[0].URL != "https://github.com/acme/lib/blob/"+found.ReleaseNotes[0].Version+"/"+news {
					t.Errorf("obstacles %q, notes %+v", found.obstacles, found.ReleaseNotes)
				}
				return
			}
			if !strings.Contains(found.obstacles, "the release notes: ") || !strings.Contains(found.obstacles, test.want) || strings.Count(found.obstacles, "\n") != strings.Count(test.want, "\n") || found.decision.Outcome != policy.NeedsPerson {
				t.Errorf("obstacles %q, want %q, outcome %q", found.obstacles, test.want, found.decision.Outcome)
			}
		})
	}
}

func TestAChangelogThatGitHubDoesNotGiveIsAskedForAgain(t *testing.T) {
	t.Parallel()

	for name, kind := range map[string]string{"the file": "file", "the tags": "tags"} {
		gitHub := withChangelog("acme/lib", "docs/NEWS.md", atTags{"v1.2.3": "a\n", "v1.2.5": "1.2.5\na\n"})
		failure := errors.New("status 502")
		gitHub.failures = map[string]error{kind: failure}
		reviews := &fakeStore{state: missing}
		if _, err := deskWith(t, libChangelog, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: []facts.Update{lib("github.com/acme/lib", "v1.2.3", "v1.2.5")}}); !errors.Is(err, failure) || len(reviews.added)+len(reviews.obstacles) != 0 {
			t.Errorf("%s: error %v, added %d, obstacles %+v", name, err, len(reviews.added), reviews.obstacles)
		}
	}
}

// TestTheTagsAChangelogWasComparedAtMustStayWhatTheyWere has an approved update
// and changes what GitHub or the memory says about the tags of its source.
func TestTheTagsAChangelogWasComparedAtMustStayWhatTheyWere(t *testing.T) {
	t.Parallel()

	approved := policy.Decision{Outcome: policy.Merge}
	contents := atTags{"v1.2.3": "1.2.3\n", "v1.2.4": "1.2.4\nnew\n1.2.3\n", "v1.2.5": "1.2.5\nnew\n1.2.4\nnew\n1.2.3\n", "v1.2.6": "1.2.6\n"}
	move := func(tags ...string) func(*fakeGitHub, *fakeStore) {
		return func(gitHub *fakeGitHub, _ *fakeStore) {
			for _, tag := range tags {
				gitHub.objects["acme/lib@"+tag] = "moved"
			}
		}
	}
	drop := func(tag string) func(*fakeGitHub, *fakeStore) {
		return func(gitHub *fakeGitHub, _ *fakeStore) {
			gitHub.extra = slices.DeleteFunc(gitHub.extra, func(name string) bool { return name == "acme/lib@"+tag })
		}
	}
	usedBefore := func(tag string) func(*fakeGitHub, *fakeStore) {
		return func(_ *fakeGitHub, reviews *fakeStore) {
			reviews.proofs = append(reviews.proofs, store.TagProof{Repository: "acme/lib", Tag: tag, Object: "earlier"})
		}
	}
	for source, update := range map[string]facts.Update{libChangelog: lib("github.com/acme/lib", "v1.2.3", "v1.2.5"), webChangelog: image("quay.io/acme/web", "1.2.3", "1.2.5")} {
		for name, test := range map[string]struct {
			change func(*fakeGitHub, *fakeStore)
			detail []string
		}{
			"unchanged":                            {move(), nil},
			"the old tag moved":                    {move("v1.2.3"), []string{"the git tag v1.2.3 of acme/lib points to moved. It pointed to object of v1.2.3 on 2026-05-01, when it was first used to find what changed in docs/NEWS.md for " + update.Package}},
			"the new tag moved":                    {move("v1.2.5"), []string{"the git tag v1.2.5 of acme/lib points to moved"}},
			"another repository has the name":      {move("v1.2.3", "v1.2.4", "v1.2.5", "v1.2.6"), []string{"the git tag v1.2.3 of acme/lib points to moved", "the git tag v1.2.5 of acme/lib points to moved"}},
			"the old tag gone":                     {drop("v1.2.3"), []string{"the git tag v1.2.3 of acme/lib can no longer be found"}},
			"the new tag gone":                     {drop("v1.2.5"), []string{"the git tag v1.2.5 of acme/lib can no longer be found"}},
			"one in between moved, not used":       {move("v1.2.4"), nil},
			"one in between moved, used before":    {usedBefore("v1.2.4"), []string{"the git tag v1.2.4 of acme/lib points to object of v1.2.4"}},
			"one after them moved, used before":    {usedBefore("v1.2.6"), nil},
			"one of another module's, used before": {usedBefore("sub/v1.2.5"), nil},
		} {
			t.Run(name+", "+update.Package, func(t *testing.T) {
				t.Parallel()

				gitHub, reviews := withChangelog("acme/lib", "docs/NEWS.md", contents), &fakeStore{state: missing}
				desk, snapshot := deskWith(t, source, gitHub, reviews), facts.Snapshot{Updates: []facts.Update{update}}
				if _, err := desk.Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil || len(reviews.added) != 1 {
					t.Fatalf("%d reviews, obstacles %v, %v", len(reviews.added), reviews.obstacles, err)
				}
				if want := []store.TagProof{{Repository: "acme/lib", Tag: "v1.2.3", Object: "object of v1.2.3"}, {Repository: "acme/lib", Tag: "v1.2.5", Object: "object of v1.2.5"}}; !slices.Equal(reviews.proofs, want) {
					t.Fatalf("remembered %v, want %v", reviews.proofs, want)
				}
				test.change(gitHub, reviews)
				for index := range reviews.proofs {
					reviews.proofs[index].FirstUsedAt = time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC)
				}
				decision, err := desk.Offer(t.Context(), store.Lease{}, approved, snapshot)
				if err != nil {
					t.Fatal(err)
				}
				var moved []string
				for _, reason := range decision.Reasons {
					if reason.Code == policy.SourceTagMoved {
						moved = append(moved, reason.Detail)
					}
				}
				if (decision.Outcome == policy.NeedsPerson) != (test.detail != nil) || !slices.EqualFunc(moved, test.detail, strings.HasPrefix) || reviews.voided != min(1, len(test.detail)) {
					t.Errorf("decision = %+v, %d voided, want %q", decision, reviews.voided, test.detail)
				}
			})
		}
	}
}

// TestTagsAreRememberedAlsoIfTheChangelogSaysTooLittle covers updates that a
// person has to look at, so that a tag that moves afterwards is still noticed.
func TestTagsAreRememberedAlsoIfTheChangelogSaysTooLittle(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		contents atTags
		twice    bool
		want     []string
	}{
		"the same file":             {atTags{"v1.2.3": "a\n", "v1.2.5": "a\n"}, false, []string{"v1.2.3", "v1.2.5"}},
		"another line changed":      {atTags{"v1.2.3": "a\n", "v1.2.5": "1.2.5\nb\n"}, false, []string{"v1.2.3", "v1.2.5"}},
		"a version not named":       {atTags{"v1.2.3": "a\n", "v1.2.5": "new\na\n"}, false, []string{"v1.2.3", "v1.2.5"}},
		"no tag of the new version": {atTags{"v1.2.3": "a\n"}, false, []string{"v1.2.3"}},
		"no tag of the old version": {atTags{"v1.2.5": "a\n"}, false, nil},
		"only a heading":            {atTags{"v1.2.3": "a\n", "v1.2.5": "1.2.5\na\n"}, false, []string{"v1.2.3", "v1.2.5"}},
		"both tags of a version":    {atTags{"v1.2.3": "a\n", "v1.2.5": "1.2.5\nnew\na\n"}, true, []string{"1.2.3", "v1.2.3", "v1.2.5"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub, reviews := withChangelog("acme/lib", "docs/NEWS.md", test.contents), &fakeStore{state: missing}
			if test.twice {
				gitHub.extra = append(gitHub.extra, "acme/lib@1.2.3")
				gitHub.objects["acme/lib@1.2.3"] = "object of v1.2.3"
			}
			snapshot := facts.Snapshot{Updates: []facts.Update{image("quay.io/acme/web", "1.2.3", "1.2.5")}}
			if _, err := deskWith(t, webChangelog, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil {
				t.Fatal(err)
			}
			var tags []string
			for _, proof := range reviews.proofs {
				tags = append(tags, proof.Tag)
			}
			if !slices.Equal(tags, test.want) || (len(reviews.added) == 1) != test.twice {
				t.Errorf("remembered %q, want %q, %d reviews, obstacles %v", tags, test.want, len(reviews.added), reviews.obstacles)
			}
		})
	}
}

// TestAChangelogIsNotReadFromAnotherRepositoryThanTheOneCompared has facts with
// the number of the repository that had the name before.
func TestAChangelogIsNotReadFromAnotherRepositoryThanTheOneCompared(t *testing.T) {
	t.Parallel()

	gitHub, reviews := withChangelog("acme/lib", "docs/NEWS.md", atTags{"v1.2.3": "a\n", "v1.2.5": "1.2.5\na\n"}), &fakeStore{state: missing}
	update := lib("github.com/acme/lib", "v1.2.3", "v1.2.5")
	update.Release.RepositoryID = publisherNumber + 1
	_, err := deskWith(t, libChangelog, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: []facts.Update{update}})
	if err == nil || !strings.Contains(err.Error(), "another number for the repository") || len(reviews.added)+len(reviews.proofs)+len(gitHub.reads) != 0 {
		t.Errorf("error %v, %d reviews, remembered %v, read %q", err, len(reviews.added), reviews.proofs, gitHub.reads)
	}
}

// TestAChangelogIsThatOfTheModuleTheEntryNames has a repository with one file
// for the module at its root and for one below, whose versions are the same.
func TestAChangelogIsThatOfTheModuleTheEntryNames(t *testing.T) {
	t.Parallel()

	contents := atTags{"v1.0.0": "1.0.0\n", "v1.1.0": "1.1.0\nnew\n1.0.0\n", "sub/v1.0.0": "1.0.0\n", "sub/v1.1.0": "1.1.0\nnew\n1.0.0\n"}
	const elsewhere = "module_sources: [{module: go.example.org/lib, repository: acme/lib, changelog: docs/NEWS.md}]"
	for name, test := range map[string]struct {
		sources, module, notes string
	}{
		"the root":                        {libChangelog, "github.com/acme/lib", "v1.1.0"},
		"below it":                        {libChangelog, "github.com/acme/lib/sub", ""},
		"below it, with an entry":         {"module_sources: [{module: github.com/acme/lib/sub, changelog: docs/NEWS.md}]", "github.com/acme/lib/sub", "sub/v1.1.0"},
		"above the entry":                 {"module_sources: [{module: github.com/acme/lib/sub, changelog: docs/NEWS.md}]", "github.com/acme/lib", ""},
		"the root, on another host":       {elsewhere, "go.example.org/lib", "v1.1.0"},
		"below the root, on another host": {elsewhere, "go.example.org/lib/sub", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub := withChangelog("acme/lib", "docs/NEWS.md", contents)
			found := collectWith(t, test.sources, gitHub, lib(test.module, "v1.0.0", "v1.1.0"))
			reads := strings.Join(gitHub.reads, "\n")
			if test.notes == "" {
				if !strings.Contains(found.obstacles, "no release for the new version") || strings.Contains(reads, "file ") {
					t.Errorf("obstacles %q, read %q", found.obstacles, gitHub.reads)
				}
				return
			}
			if found.obstacles != "" || versionsOf(found.ReleaseNotes) != test.notes || !strings.Contains(reads, "file acme/lib object of "+test.notes) {
				t.Errorf("obstacles %q, notes %+v, read %q", found.obstacles, found.ReleaseNotes, gitHub.reads)
			}
		})
	}
}

// TestAChangelogChangesNothingForNewContentUnderATag compares each outcome and
// each request with those of the same source without the file.
func TestAChangelogChangesNothingForNewContentUnderATag(t *testing.T) {
	t.Parallel()

	for name, gitHub := range map[string]func() *fakeGitHub{
		"proven by the tag": func() *fakeGitHub { return withChangelog("acme/lib", "docs/NEWS.md", atTags{"v1.2.5": "1.2.5\n"}) },
		"a longer version": func() *fakeGitHub {
			return withChangelog("acme/lib", "docs/NEWS.md", atTags{"v1.2.5": "", "v1.2.5.1": ""})
		},
		"without a tag":       func() *fakeGitHub { return withChangelog("acme/lib", "docs/NEWS.md", nil) },
		"released once more":  func() *fakeGitHub { return &fakeGitHub{releases: released("v1.2.5", "v1.2.5-ls2")} },
		"a longer one, noted": func() *fakeGitHub { return &fakeGitHub{releases: released("v1.2.5", "v1.2.5.1")} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			update := image("quay.io/acme/web", "1.2.5", "1.2.5")
			update.NewDigest = "sha256:new"
			with, without := gitHub(), gitHub()
			named := collectWith(t, webChangelog, with, update)
			plain := collectWith(t, strings.Replace(webChangelog, ", changelog: docs/NEWS.md", "", 1), without, update)
			if fmt.Sprintf("%+v", named) != fmt.Sprintf("%+v", plain) || !slices.Equal(with.reads, without.reads) {
				t.Errorf("with the file %+v after %q, without it %+v after %q", named, with.reads, plain, without.reads)
			}
		})
	}
}
