package controller_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/miselock/miselocktest"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const miseTools = "mise_tools:\n  - {tool: quill, repository: acme/tool}\n"

var (
	quill = miselocktest.Tool{Name: "quill", Repository: toolRepository, Version: "1.2.3"}
	anvil = miselocktest.Tool{Name: "anvil", Repository: "acme/anvil", Version: "3.0.0"}
)

func toolRules(lists string) string {
	return strings.Replace(policyText, "[docker]", "[docker, github-releases]", 1) + lists
}

// has gives one of the two commits a file with this content.
func (f *fixture) has(commit, path, content string) {
	f.gitHub.contents[commit+" "+path] = content
}

// changes makes these files the changed ones.
func (f *fixture) changes(paths ...string) {
	f.gitHub.comparison.Files = nil
	for _, path := range paths {
		f.gitHub.comparison.Files = append(f.gitHub.comparison.Files, change.File{Path: path, SHA: head + " " + path, Status: "modified"})
	}
	f.gitHub.pulls[0].ChangedFiles = len(paths)
}

// newMiseFixture has a pull request that moves quill in mise.toml and
// mise.lock, and the release with the files that the lock file names.
func newMiseFixture(t *testing.T) (*fixture, *toolHost) {
	t.Helper()
	f, host := newToolFixture(t)
	f.rules(t, toolRules(miseTools))
	host.releases[0].Assets = quill.At("1.2.4").Assets()
	f.gitHub.pulls[0].Title = "Update dependency quill to v1.2.4"
	f.gitHub.contents = map[string]string{}
	f.changes("mise.toml", "mise.lock")
	f.has("fork", "mise.toml", miselocktest.Config(anvil, quill))
	f.has("fork", "mise.lock", miselocktest.Lock(anvil, quill))
	f.has(head, "mise.toml", miselocktest.Config(anvil, quill.At("1.2.4")))
	f.has(head, "mise.lock", miselocktest.Lock(anvil, quill.At("1.2.4")))
	return f, host
}

// passes makes a workflow of the same pull request move the tool as well.
func (f *fixture) passes(t *testing.T, old, next string) {
	t.Helper()
	f.rules(t, toolRules(miseTools+toolInputs))
	f.changes("mise.toml", "mise.lock", workflowPath)
	f.has("fork", workflowPath, installing(oldCommit, "v1.2.3", old))
	f.has(head, workflowPath, installing(oldCommit, "v1.2.3", next))
}

// TestAReleaseHasOneHistoryInEverySpelling looks at one release through
// mise.toml, which has no v, and through an input that has one.
func TestAReleaseHasOneHistoryInEverySpelling(t *testing.T) {
	t.Parallel()

	inMise := func(f *fixture) { f.changes("mise.toml", "mise.lock") }
	inInput := func(f *fixture) { f.changes(workflowPath) }
	unchanged := func(*toolHost) {}
	fileReplaced := func(h *toolHost) { h.releases[0].Assets[0].Digest = "sha256:bb" }
	tagMoved := func(h *toolHost) { h.commits["v1.2.4"] = "three" }
	for name, test := range map[string]struct {
		first, then func(*fixture)
		change      func(*toolHost)
		version     string
		outcome     policy.Outcome
		codes       string
	}{
		"mise, then an input":                          {inMise, inInput, unchanged, "v1.2.4", policy.Merge, "verdict-missing"},
		"an input, then mise":                          {inInput, inMise, unchanged, "1.2.4", policy.Merge, "verdict-missing"},
		"a file is replaced between mise and an input": {inMise, inInput, fileReplaced, "v1.2.4", policy.NeedsPerson, "soaking tag-moved verdict-missing"},
		"a file is replaced between an input and mise": {inInput, inMise, fileReplaced, "1.2.4", policy.NeedsPerson, "content-mismatch soaking tag-moved verdict-missing"},
		"the tag moves between mise and an input":      {inMise, inInput, tagMoved, "v1.2.4", policy.NeedsPerson, "soaking tag-moved verdict-missing"},
		"the tag moves between an input and mise":      {inInput, inMise, tagMoved, "1.2.4", policy.NeedsPerson, "soaking tag-moved verdict-missing"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, host := newMiseFixture(t)
			f.passes(t, "v1.2.3", "v1.2.4")
			test.first(f)
			f.soaked(t)
			test.change(host)
			test.then(f)
			f.ask(host)
			if got := f.poll(t); got.codeOutcome != test.outcome || got.codes != test.codes {
				t.Errorf("got %+v, want %s", got, test.codes)
			}
			if updates := f.stored(t); len(updates) != 1 || updates[0].NewVersion != test.version {
				t.Errorf("updates = %+v", updates)
			}
		})
	}
}

// TestAToolInAnInputAndInMiseIsOneUpdate keeps the row of the ledger in the
// spelling of mise.toml, whether the workflow writes a v or not.
func TestAToolInAnInputAndInMiseIsOneUpdate(t *testing.T) {
	t.Parallel()

	for _, mark := range []string{"v", ""} {
		t.Run("with "+mark+"1.2.4", func(t *testing.T) {
			t.Parallel()

			f, host := newMiseFixture(t)
			f.passes(t, mark+"1.2.3", mark+"1.2.4")
			if got := f.poll(t); got.codeOutcome != policy.Hold || got.codes != "soaking verdict-missing" {
				t.Fatalf("first look: %+v", got)
			}
			updates := f.stored(t)
			if len(updates) != 1 {
				t.Fatalf("updates = %+v", updates)
			}
			update := updates[0]
			if update.OldVersion != "1.2.3" || update.NewVersion != "1.2.4" || !reflect.DeepEqual(update.Uses, []facts.ActionUse{{Path: workflowPath, Line: 8}}) ||
				!reflect.DeepEqual(update.Tool, &facts.ToolInput{Action: "acme/tools", Input: "tool-version", Manager: facts.Mise, Name: "quill", ReleaseTag: "v{version}"}) ||
				!slices.Equal(update.Files, []string{workflowPath, "mise.toml", "mise.lock"}) || len(update.LockedArtifacts) != len(miselocktest.Platforms()) || update.Release.Lock != facts.ContentMatches {
				t.Errorf("update = %+v", update)
			}
			var versions []string
			rows, err := f.pool.Query(t.Context(), `SELECT DISTINCT version FROM soak_ledger WHERE datasource = 'github-releases' AND version <> '(repository)'`)
			if err != nil {
				t.Fatal(err)
			}
			if versions, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || !slices.Equal(versions, []string{"1.2.4"}) {
				t.Errorf("the ledger has %q, %v", versions, err)
			}
			f.soaked(t)
			f.ask(host)
			if got := f.poll(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
				t.Errorf("after the soak: %+v", got)
			}
		})
	}
}

func TestAToolOfMiseSoaksFromItsFirstSighting(t *testing.T) {
	t.Parallel()

	f, host := newMiseFixture(t)
	if got := f.poll(t); got.codeOutcome != policy.Hold || got.codes != "soaking verdict-missing" {
		t.Fatalf("first look: %+v", got)
	}
	updates := f.stored(t)
	if len(updates) != 1 {
		t.Fatalf("updates = %+v", updates)
	}
	update := updates[0]
	if update.Datasource != facts.GitHubReleases || update.Package != toolRepository || update.OldVersion != "1.2.3" || update.NewVersion != "1.2.4" || update.NewDigest != "" || len(update.Uses) != 0 ||
		!reflect.DeepEqual(update.Tool, &facts.ToolInput{Manager: facts.Mise, Name: "quill", ReleaseTag: "v{version}"}) || !slices.Equal(update.Files, []string{"mise.toml", "mise.lock"}) ||
		len(update.LockedArtifacts) != len(miselocktest.Platforms()) || update.Release.Lock != facts.ContentMatches || update.Release.Content != facts.ContentMatches {
		t.Errorf("update = %+v", update)
	}
	f.soaked(t)
	f.ask(host)
	if got := f.poll(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
		t.Errorf("after the soak: %+v", got)
	}
}

// TestChangesOfMiseFilesThatTheCodeRefuses changes one thing at a time of an
// update that has soaked and would be approved.
func TestChangesOfMiseFilesThatTheCodeRefuses(t *testing.T) {
	t.Parallel()

	const (
		said      = "acme/tool 1.2.4, which is quill in mise.toml"
		unread    = "no-update unexpected-change verdict-missing"
		notPaired = "a version in mise.toml is compared only if exactly one mise.toml and the mise.lock beside it change"
		covered   = ": no check covers this change yet: "
		moved     = " here, and this change moves it in another way elsewhere"
	)
	next := quill.At("1.2.4")
	for name, test := range map[string]struct {
		change func(*testing.T, *fixture, *toolHost)
		codes  string
		detail map[policy.Code][]string
	}{
		"a checksum that the release does not have": {func(_ *testing.T, f *fixture, _ *toolHost) {
			f.has(head, "mise.lock", strings.ReplaceAll(miselocktest.Lock(anvil, next), next.Asset("linux-x64").Digest, "sha256:"+strings.Repeat("e", 64)))
		}, "content-mismatch verdict-missing", map[policy.Code][]string{policy.ContentMismatch: {
			said + ": mise.lock names an address or a checksum that the release does not have: the checksum for linux-x64 is not the one that GitHub states for the file",
		}}},
		"a file of the release was replaced": {func(_ *testing.T, _ *fixture, h *toolHost) { h.releases[0].Assets[0].Digest = "sha256:bb" }, "content-mismatch soaking tag-moved verdict-missing", nil},
		"a file that nobody locks was added": {func(_ *testing.T, _ *fixture, h *toolHost) {
			h.releases[0].Assets = append(slices.Clone(h.releases[0].Assets), anvil.Asset("linux-x64"))
		}, "soaking tag-moved verdict-missing", nil},
		"the release is gone": {func(_ *testing.T, _ *fixture, h *toolHost) { h.releases = nil }, "release-missing soaking verdict-missing", nil},
		"another line of the lock file": {func(_ *testing.T, f *fixture, _ *toolHost) {
			f.has(head, "mise.lock", strings.Replace(miselocktest.Lock(anvil, next), "github:acme/anvil", "github:mallory/anvil", 1))
		}, unread, map[policy.Code][]string{policy.UnexpectedChange: {
			"mise.lock" + covered + "line 7: only the version, the addresses and the checksums of a tool that mise.toml moves may differ",
		}}},
		"a tool that the policy does not name": {func(_ *testing.T, f *fixture, _ *toolHost) {
			f.has(head, "mise.toml", miselocktest.Config(anvil.At("3.0.1"), next))
			f.has(head, "mise.lock", miselocktest.Lock(anvil.At("3.0.1"), next))
		}, unread, map[policy.Code][]string{policy.UnexpectedChange: {
			"mise.toml" + covered + "line 2: mise_tools of the policy does not say which repository releases anvil",
		}}},
		"only mise.toml": {func(_ *testing.T, f *fixture, _ *toolHost) { f.changes("mise.toml") }, unread, map[policy.Code][]string{policy.UnexpectedChange: {"mise.toml" + covered + notPaired}}},
		"only mise.lock": {func(_ *testing.T, f *fixture, _ *toolHost) { f.changes("mise.lock") }, unread, map[policy.Code][]string{policy.UnexpectedChange: {"mise.lock" + covered + notPaired}}},
		"the lock file of another directory": {func(_ *testing.T, f *fixture, _ *toolHost) {
			f.changes("mise.toml", "tools/mise.lock")
			f.has("fork", "tools/mise.lock", miselocktest.Lock(anvil, quill))
			f.has(head, "tools/mise.lock", miselocktest.Lock(anvil, next))
		}, unread, map[policy.Code][]string{policy.UnexpectedChange: {"mise.toml" + covered + notPaired, "tools/mise.lock" + covered + notPaired}}},
		"two pairs": {func(_ *testing.T, f *fixture, _ *toolHost) {
			f.changes("mise.toml", "mise.lock", "tools/mise.toml", "tools/mise.lock")
			for _, path := range []string{"mise.toml", "mise.lock"} {
				f.has("fork", "tools/"+path, f.gitHub.contents["fork "+path])
				f.has(head, "tools/"+path, f.gitHub.contents[head+" "+path])
			}
		}, unread, nil},
		"a file that is new": {func(_ *testing.T, f *fixture, _ *toolHost) { f.gitHub.comparison.Files[1].Status = "added" }, unread, map[policy.Code][]string{policy.UnexpectedChange: {
			"mise.lock" + covered + "mise.toml and mise.lock are compared only if both exist before and after", "mise.toml" + covered + "mise.toml and mise.lock are compared only if both exist before and after",
		}}},
		"a link": {func(_ *testing.T, f *fixture, _ *toolHost) {
			f.gitHub.modes = map[string]string{"fork mise.lock": "120000", head + " mise.lock": "120000"}
		}, unread, map[policy.Code][]string{policy.UnexpectedChange: {"mise.lock" + covered + "(file mode) it is a link or submodule, or its mode changed"}}},
		"a mode that changed": {func(_ *testing.T, f *fixture, _ *toolHost) {
			f.gitHub.modes = map[string]string{head + " mise.toml": "100755"}
		}, unread, map[policy.Code][]string{policy.UnexpectedChange: {"mise.toml" + covered + "(file mode) it is a link or submodule, or its mode changed"}}},
		"a private key in the file": {func(_ *testing.T, f *fixture, _ *toolHost) {
			const key = "\n[env]\nKEY = \"AGE-SECRET-KEY-\"\n"
			f.has("fork", "mise.toml", miselocktest.Config(anvil, quill)+key)
			f.has(head, "mise.toml", miselocktest.Config(anvil, next)+key)
		}, "secret-change verdict-missing", nil},
		"the content cannot be read": {func(_ *testing.T, f *fixture, _ *toolHost) { f.gitHub.failures["content fork"] = errDown }, "incomplete-data verdict-missing", nil},
		"another file as well": {func(_ *testing.T, f *fixture, _ *toolHost) {
			f.changes("mise.toml", "mise.lock", "go.mod")
		}, "package-file unexpected-change verdict-missing", nil},
		"a lower version": {func(_ *testing.T, f *fixture, _ *toolHost) {
			f.has("fork", "mise.toml", miselocktest.Config(anvil, quill.At("1.2.5")))
			f.has("fork", "mise.lock", miselocktest.Lock(anvil, quill.At("1.2.5")))
		}, "not-allowed unknown-kind verdict-missing", nil},
		"a title with another version": {func(_ *testing.T, f *fixture, _ *toolHost) {
			f.gitHub.pulls[0].Title = "Update dependency quill to v1.3.0"
		}, "title-mismatch verdict-missing", nil},
		"an input of an action moves the tool to another version": {func(t *testing.T, f *fixture, _ *toolHost) {
			t.Helper()
			f.passes(t, "v1.2.3", "v1.2.5")
		}, unread, map[policy.Code][]string{policy.UnexpectedChange: {
			workflowPath + covered + "(line 8) acme/tool goes from v1.2.3 to v1.2.5" + moved, "mise.lock" + covered + "acme/tool goes from 1.2.3 to 1.2.4" + moved, "mise.toml" + covered + "acme/tool goes from 1.2.3 to 1.2.4" + moved,
		}}},
		"an input of an action moves the tool from another version": {func(t *testing.T, f *fixture, _ *toolHost) {
			t.Helper()
			f.passes(t, "v1.2.2", "v1.2.4")
		}, unread, map[policy.Code][]string{policy.UnexpectedChange: {
			workflowPath + covered + "(line 8) acme/tool goes from v1.2.2 to v1.2.4" + moved, "mise.lock" + covered + "acme/tool goes from 1.2.3 to 1.2.4" + moved, "mise.toml" + covered + "acme/tool goes from 1.2.3 to 1.2.4" + moved,
		}}},
		"an input moves the tool too, and another line of the workflow changes": {func(t *testing.T, f *fixture, _ *toolHost) {
			t.Helper()
			f.passes(t, "v1.2.3", "v1.2.4 # checked")
		}, "unexpected-change verdict-missing", map[policy.Code][]string{policy.UnexpectedChange: {
			workflowPath + covered + "          tool-version: v1.2.4 # checked",
		}}},
		"an input moves the tool too, and another line of the lock file changes": {func(t *testing.T, f *fixture, _ *toolHost) {
			t.Helper()
			f.passes(t, "v1.2.3", "v1.2.4")
			f.has(head, "mise.lock", strings.Replace(miselocktest.Lock(anvil, next), "github:acme/anvil", "github:mallory/anvil", 1))
		}, "unexpected-change verdict-missing", map[policy.Code][]string{policy.UnexpectedChange: {
			"mise.lock" + covered + "line 7: only the version, the addresses and the checksums of a tool that mise.toml moves may differ",
		}}},
		"an input moves the tool too, and a checksum is not that of the release": {func(t *testing.T, f *fixture, _ *toolHost) {
			t.Helper()
			f.passes(t, "v1.2.3", "v1.2.4")
			f.has(head, "mise.lock", strings.ReplaceAll(miselocktest.Lock(anvil, next), next.Asset("linux-x64").Digest, "sha256:"+strings.Repeat("e", 64)))
		}, "content-mismatch verdict-missing", nil},
		"no entry in the policy": {func(t *testing.T, f *fixture, _ *toolHost) { t.Helper(); f.rules(t, toolRules("")) }, "no-update package-file unexpected-change verdict-missing", nil},
		"no rule in the policy":  {func(t *testing.T, f *fixture, _ *toolHost) { t.Helper(); f.rules(t, policyText+miseTools) }, "no-update package-file unexpected-change verdict-missing", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, host := newMiseFixture(t)
			f.soaked(t)
			test.change(t, f, host)
			f.ask(host)
			got := f.poll(t)
			if got.codes != test.codes || got.codeOutcome == policy.Merge {
				t.Errorf("got %+v, want %s", got, test.codes)
			}
			for code, want := range test.detail {
				if details := f.details(t, code); !slices.Equal(details, want) {
					t.Errorf("%s = %q\nwant %q", code, details, want)
				}
			}
		})
	}
}

// TestTwoToolsOfMiseAreTwoUpdates moves both tools, of which one has a release
// that GitHub does not have.
func TestTwoToolsOfMiseAreTwoUpdates(t *testing.T) {
	t.Parallel()

	f, host := newMiseFixture(t)
	f.rules(t, toolRules(miseTools+"  - {tool: anvil, repository: acme/anvil}\n"))
	f.gitHub.pulls[0].Title = "Update tools"
	f.has(head, "mise.toml", miselocktest.Config(anvil.At("3.0.1"), quill.At("1.2.4")))
	f.has(head, "mise.lock", miselocktest.Lock(anvil.At("3.0.1"), quill.At("1.2.4")))
	f.soaked(t)
	f.ask(host)
	got := f.poll(t)
	if updates := f.stored(t); len(updates) != 2 || updates[0].Package != "acme/anvil" || updates[1].Package != toolRepository {
		t.Fatalf("updates = %+v", updates)
	}
	if got.codeOutcome == policy.Merge {
		t.Errorf("got %+v", got)
	}
}
