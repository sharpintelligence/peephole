package controller_test

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/version"
)

const firstComment = 101

const modulePolicy = policyText + `
  - {name: modules, repositories: [acme/shop], datasources: [go], packages: ["**"], paths: ["**/go.mod", "**/go.sum"], kinds: [patch], soak: 7d}
`

type fakeModules struct {
	result gomodule.Result
	err    error
	asked  []gomodule.Change
}

func (f *fakeModules) Analyze(_ context.Context, change gomodule.Change) (gomodule.Result, error) {
	f.asked = append(f.asked, change)
	return f.result, f.err
}

func withModules(t *testing.T, rules string) (*fixture, *fakeModules) {
	t.Helper()
	f := newFixture(t)
	parsed, err := policy.Parse([]byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	modules := &fakeModules{result: gomodule.Result{
		Updates: []facts.Update{{Datasource: facts.Go, Package: "example.com/web", OldVersion: "v1.2.3", NewVersion: "v1.2.4", Kind: version.Patch, NewDigest: "h1:new"}},
		Removed: []string{"example.com/extra v1.0.0"},
	}}
	f.options.Policy, f.options.Modules, f.releases.release.ServedDigest = parsed, modules, "h1:new"
	f.gitHub.comparison.Files = []change.File{{Path: "go.mod", SHA: head + " go.mod", Status: "modified"}, {Path: "go.sum", SHA: head + " go.sum", Status: "modified"}}
	f.gitHub.pulls[0].ChangedFiles = 2
	f.gitHub.contents = map[string]string{"fork go.mod": "old module", "fork go.sum": "old sums", head + " go.mod": "new module", head + " go.sum": "new sums", "fork main.go": "", head + " main.go": ""}
	return f, modules
}

func TestModuleUpdateIsApprovedByTheCode(t *testing.T) {
	t.Parallel()

	f, modules := withModules(t, modulePolicy)
	f.soaked(t)
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.latest(t); got.codeOutcome != policy.Merge {
		t.Errorf("decision = %+v", got)
	}
	want := gomodule.Change{
		Owner:  "acme",
		Before: gomodule.Files{Module: []byte("old module"), Checksums: []byte("old sums")},
		After:  gomodule.Files{Module: []byte("new module"), Checksums: []byte("new sums")},
	}
	if len(modules.asked) == 0 || modules.asked[0].Owner != want.Owner || !slices.Equal(modules.asked[0].Before.Module, want.Before.Module) ||
		!slices.Equal(modules.asked[0].Before.Checksums, want.Before.Checksums) || !slices.Equal(modules.asked[0].After.Module, want.After.Module) || !slices.Equal(modules.asked[0].After.Checksums, want.After.Checksums) {
		t.Errorf("asked about %s", modules.asked)
	}
	if text := f.gitHub.comments[firstComment]; !strings.Contains(text, "Gone from the build: `example.com/extra v1.0.0`") {
		t.Errorf("the comment does not say what is gone: %s", text)
	}
}

// TestGatherAsksAboutModulesOnlyWithAClientAndAPolicy collects the facts as a
// replay does. Without the client or the policy, go.mod and go.sum stay files
// that nobody reads.
func TestGatherAsksAboutModulesOnlyWithAClientAndAPolicy(t *testing.T) {
	t.Parallel()

	moduleFiles := []string{"go.mod", "go.sum"}
	for name, test := range map[string]struct {
		rules   string
		sources func(*controller.Sources)
		updates int
	}{
		"with both":               {modulePolicy, func(*controller.Sources) {}, 1},
		"without a policy":        {modulePolicy, func(s *controller.Sources) { s.Policy = nil }, 0},
		"without a client":        {modulePolicy, func(s *controller.Sources) { s.Modules = nil }, 0},
		"without a rule for them": {policyText, func(*controller.Sources) {}, 0},
		"without either":          {policyText, func(s *controller.Sources) { s.Modules, s.Policy = nil, nil }, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, modules := withModules(t, test.rules)
			sources := controller.Sources{
				PullRequests: f.gitHub, Releases: f.releases, Modules: modules, Policy: f.options.Policy, Ledger: quietLedger{},
				Logger: slog.New(slog.DiscardHandler), Now: time.Now,
			}
			test.sources(&sources)
			snapshot, err := controller.Gather(t.Context(), sources, repository, f.gitHub.pulls[0].Number)
			if err != nil {
				t.Fatal(err)
			}
			if len(snapshot.Updates) != test.updates || (len(modules.asked) > 0) != (test.updates > 0) || len(snapshot.Incomplete) != 0 || !slices.Equal(snapshot.Files, moduleFiles) {
				t.Errorf("updates = %+v, files = %v, incomplete = %v, asked %d times", snapshot.Updates, snapshot.Files, snapshot.Incomplete, len(modules.asked))
			}
			if read := len(snapshot.PackageFiles) > 0; read != (test.updates > 0) {
				t.Errorf("package files = %v", snapshot.PackageFiles)
			}
			for _, update := range snapshot.Updates {
				if update.Datasource != facts.Go || !slices.Equal(update.Files, moduleFiles) || update.Release.ServedDigest != "h1:new" {
					t.Errorf("update = %+v", update)
				}
			}
		})
	}
}

func TestModuleChangesThatAreNotApproved(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		rules   string
		edit    func(*fixture, *fakeModules)
		outcome policy.Outcome
		reason  policy.Code
		detail  string
		asked   bool
	}{
		{"no rule names them", policyText, func(*fixture, *fakeModules) {}, policy.NeedsPerson, policy.PackageFile, "go.mod", false},
		{"no client", modulePolicy, func(f *fixture, _ *fakeModules) { f.options.Modules = nil }, policy.NeedsPerson, policy.PackageFile, "go.mod", false},
		{"a problem", modulePolicy, func(_ *fixture, m *fakeModules) { m.result = gomodule.Result{Problems: []string{"go.mod is odd"}} }, policy.NeedsPerson, policy.UnexpectedChange, "go.mod is odd", true},
		{"a service is down", modulePolicy, func(_ *fixture, m *fakeModules) { m.result, m.err = gomodule.Result{}, errDown }, policy.Hold, policy.IncompleteData, "commits and files", true},
		{"workspace", modulePolicy, func(f *fixture, _ *fakeModules) { f.gitHub.contents["fork go.work"] = "go 1.27" }, policy.NeedsPerson, policy.UnexpectedChange, "workspace", false},
		{"checksums of no module", modulePolicy, func(f *fixture, _ *fakeModules) {
			f.gitHub.comparison.Files[1] = change.File{Path: "other/go.sum", SHA: head + " other/go.sum", Status: "modified"}
			f.gitHub.contents["fork other/go.sum"], f.gitHub.contents[head+" other/go.sum"] = "old", "new"
		}, policy.NeedsPerson, policy.UnexpectedChange, "go.mod and go.sum of the module are read", false},
		{"new checksum file", modulePolicy, func(f *fixture, _ *fakeModules) { f.gitHub.comparison.Files[1].Status = "added" }, policy.NeedsPerson, policy.UnexpectedChange, "go.mod and go.sum of the module are read", false},
		{"link", modulePolicy, func(f *fixture, _ *fakeModules) {
			f.gitHub.modes = map[string]string{"fork go.sum": "120000", head + " go.sum": "120000"}
		}, policy.NeedsPerson, policy.UnexpectedChange, "link or submodule", false},
		{"module file that is a link", modulePolicy, func(f *fixture, _ *fakeModules) {
			f.gitHub.modes = map[string]string{"fork go.mod": "120000", head + " go.mod": "120000"}
		}, policy.NeedsPerson, policy.UnexpectedChange, "link or submodule", false},
		{"content cannot be read", modulePolicy, func(f *fixture, _ *fakeModules) { f.gitHub.failures["content fork"] = errDown }, policy.Hold, policy.IncompleteData, "commits and files", false},
		{"files cannot be listed", modulePolicy, func(f *fixture, _ *fakeModules) { f.gitHub.failures["tree "+head] = errDown }, policy.Hold, policy.IncompleteData, "commits and files", false},
		{"another object than the comparison names", modulePolicy, func(f *fixture, _ *fakeModules) { f.gitHub.comparison.Files[1].SHA = "other" }, policy.Hold, policy.IncompleteData, "commits and files", false},
		{"source code changes too", modulePolicy, func(f *fixture, _ *fakeModules) {
			f.gitHub.comparison.Files = append(f.gitHub.comparison.Files, change.File{Path: "main.go", SHA: head + " main.go", Status: "modified"})
			f.gitHub.pulls[0].ChangedFiles = 3
		}, policy.NeedsPerson, policy.UnexpectedChange, "main.go", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			f, modules := withModules(t, test.rules)
			test.edit(f, modules)
			if err := controller.New(f.options).Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := f.latest(t); got.codeOutcome != test.outcome || !strings.Contains(got.codes, string(test.reason)) {
				t.Errorf("decision = %+v, want %s because of %s", got, test.outcome, test.reason)
			}
			if text := f.gitHub.comments[firstComment]; !strings.Contains(text, test.detail) {
				t.Errorf("the comment does not say %q: %s", test.detail, text)
			}
			if (len(modules.asked) > 0) != test.asked {
				t.Errorf("the module services were asked %d times", len(modules.asked))
			}
		})
	}
}

// TestAModuleVersionNeverMoves has the checksum database name another hash
// for a version after it confirmed the pinned one for long enough.
func TestAModuleVersionNeverMoves(t *testing.T) {
	t.Parallel()

	f, _ := withModules(t, modulePolicy)
	f.soaked(t)
	if _, err := f.pool.Exec(t.Context(), `UPDATE soak_ledger SET last_seen_at = now()`); err != nil {
		t.Fatal(err)
	}
	f.releases.release.Content, f.releases.release.ServedDigest = facts.ContentDiffers, "h1:other"
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.latest(t); got.codeOutcome != policy.NeedsPerson || !strings.Contains(got.codes, string(policy.ContentMismatch)) {
		t.Errorf("decision = %+v", got)
	}
}

// TestOnlyOneModuleFileChanged reads the other one as well.
func TestOnlyOneModuleFileChanged(t *testing.T) {
	t.Parallel()

	f, modules := withModules(t, modulePolicy)
	f.gitHub.comparison.Files = f.gitHub.comparison.Files[:1]
	f.gitHub.pulls[0].ChangedFiles = 1
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(modules.asked) != 1 || string(modules.asked[0].After.Checksums) != "new sums" {
		t.Errorf("asked about %s", modules.asked)
	}
}

// TestAMissingVersionIsAskedAboutAgain has a public service that did not know
// a version when it was new.
func TestAMissingVersionIsAskedAboutAgain(t *testing.T) {
	t.Parallel()

	f, modules := withModules(t, modulePolicy)
	found := modules.result
	watcher := controller.New(f.options)
	for _, result := range []gomodule.Result{{Problems: []string{"not a public module version"}, AskAgain: true}, found} {
		modules.result = result
		if err := watcher.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.latest(t); got.codeOutcome != policy.Hold || got.codes != "soaking verdict-missing" {
		t.Errorf("decision = %+v", got)
	}
}

// TestFailedModuleLookupIsTriedAgain makes sure that only an answer is remembered.
func TestFailedModuleLookupIsTriedAgain(t *testing.T) {
	t.Parallel()

	f, modules := withModules(t, modulePolicy)
	modules.err = errDown
	watcher := controller.New(f.options)
	for _, failure := range []error{errDown, nil, nil} {
		modules.err = failure
		if err := watcher.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	const failedAndAnswered = 2
	if len(modules.asked) != failedAndAnswered {
		t.Errorf("asked %d times", len(modules.asked))
	}
}
