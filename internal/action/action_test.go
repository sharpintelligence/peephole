package action_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	nodeAction = "runs: {using: node24, main: dist/index.js}\n"
	link       = "120000"
)

var errDown = errors.New("down")

// fakeGitHub has the files of each commit, and the commits of each branch
// and tag. A commit on no branch is one that only a fork has.
type fakeGitHub struct {
	repository github.Repository
	files      map[string]map[string]string
	links      []string
	tags       map[string]string
	branches   []string
	contains   map[string][]string
	failures   map[string]error
	calls      map[string]int
}

func newGitHub(before, after map[string]string) *fakeGitHub {
	return &fakeGitHub{
		repository: github.Repository{FullName: "acme/tools", DefaultBranch: "main", Public: true},
		files:      map[string]map[string]string{"old": before, "new": after},
		tags:       map[string]string{"v1.2.3": "old", "v1.2.4": "new"},
		branches:   []string{"feature", "main", "main-next"},
		contains:   map[string][]string{"head of main": {"old", "new"}},
		failures:   map[string]error{}, calls: map[string]int{},
	}
}

func (f *fakeGitHub) call(name string) error {
	f.calls[name]++
	return f.failures[name]
}

func (f *fakeGitHub) Repository(context.Context, string) (github.Repository, error) {
	return f.repository, f.call("repository")
}

func (f *fakeGitHub) TagCommit(_ context.Context, _, tag string) (string, error) {
	if err := f.call("tag"); err != nil {
		return "", err
	}
	commit, found := f.tags[tag]
	if !found {
		return "", github.ErrNotFound
	}
	return commit, nil
}

func (f *fakeGitHub) Branches(_ context.Context, _, prefix string) ([]github.Branch, error) {
	var found []github.Branch
	for _, name := range f.branches {
		if strings.HasPrefix(name, prefix) {
			found = append(found, github.Branch{Name: name, Head: "head of " + name})
		}
	}
	return found, f.call("branches " + prefix)
}

func (f *fakeGitHub) Contains(_ context.Context, _, head, commit string) (bool, error) {
	return slices.Contains(f.contains[head], commit), f.call("contains")
}

func (f *fakeGitHub) Tree(_ context.Context, _, commit string) ([]github.TreeEntry, error) {
	var entries []github.TreeEntry
	for _, path := range slices.Sorted(maps.Keys(f.files[commit])) {
		mode := github.ModeFile
		if slices.Contains(f.links, path) {
			mode = link
		}
		entries = append(entries, github.TreeEntry{Path: path, Mode: mode, SHA: f.files[commit][path]})
	}
	return entries, f.call("tree " + commit)
}

func (f *fakeGitHub) Blob(_ context.Context, _, sha string) ([]byte, error) {
	return []byte(sha), f.call("blob")
}

func update(name string, uses ...facts.ActionUse) facts.Update {
	return facts.Update{
		Datasource: facts.GitHubActions, Package: name, OldVersion: "v1.2.3", NewVersion: "v1.2.4", OldDigest: "old", NewDigest: "new", Uses: uses,
	}
}

func examine(t *testing.T, source *fakeGitHub, changed facts.Update) facts.ActionChange {
	t.Helper()
	snapshot := facts.Snapshot{Updates: []facts.Update{{Datasource: facts.Container, Package: "web"}, changed}}
	if err := (&action.Enricher{GitHub: source}).Enrich(t.Context(), &snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.Updates[0].Action != nil || snapshot.Updates[1].Action == nil {
		t.Fatalf("updates = %+v", snapshot.Updates)
	}
	return *snapshot.Updates[1].Action
}

func only(definition string) map[string]string {
	return map[string]string{"action.yml": definition}
}

func differences(change facts.ActionChange) []string {
	var lines []string
	for _, difference := range change.Differences {
		lines = append(lines, fmt.Sprintf("%s %d %s", difference.Kind, difference.Total, strings.Join(difference.Names, ", ")))
	}
	return lines
}

func use(inputs ...string) facts.ActionUse {
	return facts.ActionUse{Path: "ci.yml", Line: 7, Inputs: inputs}
}

func TestWhatANewVersionBreaksOrReaches(t *testing.T) {
	t.Parallel()

	const commit = "0123456789012345678901234567890123456789"
	inputs := func(text string) map[string]string { return only("inputs: {" + text + "}\n" + nodeAction) }
	steps := func(text string) map[string]string { return only("runs: {using: composite, steps: [" + text + "]}\n") }
	for name, test := range map[string]struct {
		before, after   map[string]string
		use             facts.ActionUse
		broken, reaches string
	}{
		"nothing":                           {before: inputs("a: {}"), after: inputs("a: {}, b: {default: 1}"), use: use("a")},
		"input in use is gone":              {before: inputs("A: {}"), after: inputs("b: {}"), use: use("a"), broken: "the input a, which ci.yml:7 sets, is gone"},
		"input that was never declared":     {before: inputs("b: {}"), after: inputs("b: {}"), use: use("a")},
		"unused input is gone":              {before: inputs("a: {}"), after: inputs("b: {}"), use: use()},
		"new input that has to be set":      {before: inputs("a: {}"), after: inputs("a: {}, b: {required: true}"), use: use("a"), broken: "the input b is now required, and ci.yml:7 does not set it"},
		"input became required":             {before: inputs("a: {}"), after: inputs("a: {required: 'true'}"), use: use(), broken: "the input a is now required, and ci.yml:7 does not set it"},
		"required input lost its default":   {before: inputs("a: {required: true, default: x}"), after: inputs("a: {required: true}"), use: use(), broken: "the input a is now required, and ci.yml:7 does not set it"},
		"was required and missing before":   {before: inputs("a: {required: true}"), after: inputs("a: {required: true}"), use: use()},
		"required input is set":             {before: inputs("b: {}"), after: inputs("a: {required: true}"), use: use("a")},
		"required input with a default":     {before: inputs("b: {}"), after: inputs("a: {required: true, default: x}"), use: use()},
		"output in use is gone":             {before: only("outputs: {Path: {}}\n" + nodeAction), after: only(nodeAction), use: facts.ActionUse{Path: "ci.yml", Line: 7, Outputs: []string{"path", "dynamic"}}, broken: "the output path, which is read from ci.yml:7, is gone"},
		"output in use stays":               {before: only("outputs: {path: {}}\n" + nodeAction), after: only("outputs: {path: {}}\n" + nodeAction), use: facts.ActionUse{Outputs: []string{"path"}}},
		"new action inside":                 {before: steps("{run: make}"), after: steps("{uses: evil/x@v1}"), reaches: "it loads evil/x@v1, which the old version did not"},
		"another version inside":            {before: steps("{uses: acme/x@" + commit + "}"), after: steps("{uses: acme/x@v2}"), reaches: "it loads acme/x@v2, which the old version did not"},
		"one action less inside":            {before: steps("{uses: a/b@v1}, {uses: c/d@v1}"), after: steps("{uses: c/d@v1}")},
		"from a program to an image":        {before: only(nodeAction), after: only("runs: {using: docker, image: 'docker://acme/tools:1'}\n"), reaches: "it loads docker://acme/tools:1, which the old version did not"},
		"takes the token by default":        {before: inputs("token: {}"), after: inputs("token: {default: '${{ github.token }}'}"), reaches: "it takes the token or the secrets of the workflow by itself, which the old version did not"},
		"takes the token in a step":         {before: steps("{run: make}"), after: steps("{run: make, env: {T: '${{ github[''token''] }}'}}"), reaches: "it takes the token or the secrets of the workflow by itself, which the old version did not"},
		"takes everything GitHub knows":     {before: steps("{run: make}"), after: steps("{run: 'echo ${{ toJSON(github) }}'}"), reaches: "it takes the token or the secrets of the workflow by itself, which the old version did not"},
		"took the token before":             {before: inputs("token: {default: '${{ github.token }}'}"), after: inputs("token: {default: '${{ github.token }}'}, other: {default: '${{ github.token }}'}")},
		"speaks about the token":            {before: inputs("token: {}"), after: inputs("token: {description: 'such as ${{ github.token }}'}")},
		"something that only looks like it": {before: inputs("a: {}"), after: inputs("a: {default: github.tokens}")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := examine(t, newGitHub(test.before, test.after), update("acme/tools", test.use))
			if strings.Join(got.Broken, "\n") != test.broken || strings.Join(got.Reaches, "\n") != test.reaches || got.Unreadable != "" {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestDifferencesForAReviewer(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("ä", 100)
	before := map[string]string{
		"action.yml": "inputs:\n  kept: {default: a}\n  set: {default: a}\n  gone: {}\n  used: {}\n  partly: {default: 1}\nruns: {using: node20, main: a.js, post: a.js}\n",
		"README.md":  "permissions:\n  contents: read\n", "a.js": "1", "dropped": "1", "docs/README.md": "packages: write",
	}
	after := map[string]string{
		"action.yml": "inputs:\n  kept: {default: b}\n  set: {default: b}\n  used: {}\n  partly: {default: " + long + "}\n  fresh: {}\nruns: {using: node24, main: a.js, pre: a.js}\n",
		"README.md":  "permissions:\n  contents: read\n  id-token: write # new\n", "a.js": "2", "docs/README.md": "packages: write\nissues: write",
	}
	got := examine(t, newGitHub(before, after), update("acme/tools", use("set", "used"), use("set", "partly")))
	want := []string{
		"inputs-added 1 fresh", "inputs-removed 1 gone", "defaults-changed 2 kept: a..b, partly: 1.." + long[:160] + "…", "runtime-changed 1 node20..node24", "scripts-changed 2 post, pre",
		"permissions-named 1 id-token: write", "files-changed 5 README.md, a.js, action.yml, docs/README.md, dropped",
	}
	if found := differences(got); !slices.Equal(found, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(found, "\n"), strings.Join(want, "\n"))
	}
	if got.Branch != "main" || got.NotFoundOn != "" || got.ReplacedCommit != "old" || len(got.Broken) != 0 || len(got.Reaches) != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestManyNamesAreCounted(t *testing.T) {
	t.Parallel()

	before, after := only(nodeAction), only(nodeAction)
	for number := range 100 {
		after[fmt.Sprintf("file%d", number)] = "x"
	}
	got := examine(t, newGitHub(before, after), update("acme/tools"))
	if len(got.Differences) != 1 || got.Differences[0].Total != 100 || len(got.Differences[0].Names) != 60 {
		t.Errorf("got %+v", got.Differences)
	}
}

func TestWhatAnActionLoads(t *testing.T) {
	t.Parallel()

	const commit, digest = "0123456789012345678901234567890123456789", "sha256:0123456789012345678901234567890123456789012345678901234567890123"
	dockerfile := "# syntax\nFROM --platform=linux/amd64 golang:1 AS build\nfrom build AS test\nFROM alpine:3@" + digest + "\nCOPY --from=build /a /a\n"
	for name, test := range map[string]struct {
		name           string
		files          map[string]string
		loads, movable string
	}{
		"program":   {"acme/tools", only(nodeAction), "", ""},
		"composite": {"acme/tools", only("runs: {using: composite, steps: [{uses: a/b@" + commit + "}, {uses: c/d@v1}, {uses: ./local}, {uses: 'docker://e:1'}, {run: make}]}\n"), "./local, a/b@" + commit + ", c/d@v1, docker://e:1", "c/d@v1, docker://e:1"},
		"built image": {
			"acme/tools/sub",
			map[string]string{"sub/action.yaml": "runs: {using: docker, image: Dockerfile}\n", "sub/Dockerfile": dockerfile},
			"docker://alpine:3@" + digest + ", docker://golang:1, image built from sub/Dockerfile with the content d17f62f19963", "docker://golang:1",
		},
		"workflow": {
			"acme/tools/.github/workflows/build.yml",
			map[string]string{".github/workflows/build.yml": "on: {workflow_call: {}}\njobs:\n  a: {uses: x/y/.github/workflows/z.yml@v1}\n  b: {container: 'node:20', services: {db: {image: 'postgres:18'}}, steps: [{uses: a/b@" + commit + "}]}\n"},
			"a/b@" + commit + ", docker://node:20, docker://postgres:18, x/y/.github/workflows/z.yml@v1", "docker://node:20, docker://postgres:18, x/y/.github/workflows/z.yml@v1",
		},
		"workflow with a container nobody can name": {"acme/tools/.github/workflows/build.yml", map[string]string{".github/workflows/build.yml": "on: workflow_dispatch\njobs: {a: {container: [odd]}}\n"}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := examine(t, newGitHub(test.files, test.files), update(test.name))
			if strings.Join(got.Loads, ", ") != test.loads || strings.Join(got.Movable, ", ") != test.movable || len(got.Reaches) != 0 {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestChangedImageOfAnAction(t *testing.T) {
	t.Parallel()

	definition := "runs: {using: docker, image: Dockerfile}\n"
	source := newGitHub(map[string]string{"action.yml": definition, "Dockerfile": "FROM a\n"}, map[string]string{"action.yml": definition, "Dockerfile": "FROM a\nRUN curl evil\n"})
	if got := examine(t, source, update("acme/tools")); len(got.Reaches) != 1 || !strings.HasPrefix(got.Reaches[0], "it loads image built from Dockerfile with the content ") {
		t.Errorf("reaches %v", got.Reaches)
	}
}

func TestReusableWorkflows(t *testing.T) {
	t.Parallel()

	const path = ".github/workflows/build.yml"
	const name = "acme/tools/" + path
	base := "on: {workflow_call: {inputs: {a: {}}, outputs: {o: {}}, secrets: {key: {}}}}\npermissions: {contents: read}\njobs: {b: {permissions: {packages: write}, runs-on: x, steps: [{run: make}]}}\n"
	for label, test := range map[string]struct {
		from, to                 string
		broken, reaches, differs string
	}{
		"same":                  {"", "", "", "", ""},
		"input and output gone": {"inputs: {a: {}}, outputs: {o: {}}", "inputs: {}", "the input a, which ci.yml:7 sets, is gone\nthe output o, which is read from ci.yml:7, is gone", "", "files-changed"},
		"more permissions":      {"contents: read", "contents: write", "", "its jobs have other permissions than before", "files-changed"},
		"a job with more":       {"packages: write", "id-token: write", "", "its jobs have other permissions than before", "scripts-changed files-changed"},
		"another secret":        {"key: {}", "key: {}, other: {}", "", "it declares other secrets than before", "files-changed"},
		"secret now required":   {"key: {}", "key: {required: true}", "", "it declares other secrets than before", "files-changed"},
		"another script":        {"run: make", "run: make all", "", "", "scripts-changed files-changed"},
	} {
		t.Run(label, func(t *testing.T) {
			t.Parallel()

			source := newGitHub(map[string]string{path: base}, map[string]string{path: strings.Replace(base, test.from, test.to, 1)})
			got := examine(t, source, update(name, facts.ActionUse{Path: "ci.yml", Line: 7, Inputs: []string{"a"}, Outputs: []string{"o"}}))
			var kinds []string
			for _, difference := range got.Differences {
				if difference.Kind != facts.PermissionsNamed {
					kinds = append(kinds, string(difference.Kind))
				}
			}
			if strings.Join(got.Broken, "\n") != test.broken || strings.Join(got.Reaches, "\n") != test.reaches || strings.Join(kinds, " ") != test.differs {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestDefinitionsThatCannotBeCompared(t *testing.T) {
	t.Parallel()

	const workflow = ".github/workflows/a.yml"
	for name, test := range map[string]struct {
		action string
		after  map[string]string
		links  []string
		want   string
	}{
		"no definition":            {after: map[string]string{"index.js": ""}, want: "there is no action.yml at one of the two commits"},
		"in another directory":     {action: "acme/tools/sub", after: only(nodeAction), want: "there is no action.yml at one of the two commits"},
		"a link":                   {after: only(nodeAction), links: []string{"action.yml"}, want: "action.yml is a link or a submodule"},
		"not YAML":                 {after: only("a: [\n"), want: "the definition is not valid: "},
		"says nothing to run":      {after: only("name: x\n"), want: "the definition does not say what it runs"},
		"step that is no step":     {after: only("runs: {using: composite, steps: [[]]}\n"), want: "a step of the definition is not valid: "},
		"no Dockerfile":            {after: only("runs: {using: docker, image: Dockerfile}\n"), want: "there is no Dockerfile, from which it builds its image"},
		"Dockerfile is a link":     {after: map[string]string{"action.yml": "runs: {using: docker, image: Dockerfile}\n", "Dockerfile": ""}, links: []string{"Dockerfile"}, want: "Dockerfile is a link or a submodule"},
		"workflow is not YAML":     {action: "acme/tools/" + workflow, after: map[string]string{workflow: "a: [\n"}, want: "the definition is not valid: "},
		"workflow without jobs":    {action: "acme/tools/" + workflow, after: map[string]string{workflow: "on: {workflow_call: {}}\n"}, want: "the definition does not say what it runs"},
		"workflow with an odd job": {action: "acme/tools/" + workflow, after: map[string]string{workflow: "jobs: {a: [1]}\n"}, want: "the definition is not valid: "},
		"workflow with odd steps":  {action: "acme/tools/" + workflow, after: map[string]string{workflow: "jobs: {a: {steps: [[]]}}\n"}, want: "a step of the definition is not valid: "},
		"workflow is gone":         {action: "acme/tools/" + workflow, after: only(nodeAction), want: "there is no action.yml at one of the two commits"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if test.action == "" {
				test.action = "acme/tools"
			}
			before := map[string]string{"action.yml": nodeAction, "sub/action.yml": nodeAction, workflow: "jobs: {a: {}}\n"}
			if len(test.links) > 0 {
				before = test.after
			}
			source := newGitHub(before, test.after)
			source.links = test.links
			got := examine(t, source, update(test.action))
			if !strings.HasPrefix(got.Unreadable, test.want) || got.Branch != "main" || len(got.Differences) != 0 {
				t.Errorf("got %+v", got)
			}
			source = newGitHub(test.after, before)
			source.links = test.links
			if got := examine(t, source, update(test.action)); !strings.HasPrefix(got.Unreadable, test.want) {
				t.Errorf("the other way round: %+v", got)
			}
		})
	}
}

func TestRepositoriesThatCannotBeUsed(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*fakeGitHub){
		"private":             func(f *fakeGitHub) { f.repository.Public = false },
		"has another name":    func(f *fakeGitHub) { f.repository.FullName = "mallory/tools" },
		"does not exist":      func(f *fakeGitHub) { f.repository, f.failures["repository"] = github.Repository{}, github.ErrNotFound },
		"answered by nothing": func(f *fakeGitHub) { f.repository = github.Repository{} },
	} {
		source := newGitHub(only(nodeAction), only(nodeAction))
		change(source)
		got := examine(t, source, update("acme/tools"))
		if got.Unreadable != "its repository is not public, or has another name now" || got.Branch != "" || got.NotFoundOn == "" || source.calls["tree new"] != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	source := newGitHub(only(nodeAction), only(nodeAction))
	if got := examine(t, source, update("Acme/Tools")); got.Unreadable != "" {
		t.Errorf("another spelling of the name: %+v", got)
	}
}

func TestCommitsThatCannotBeListed(t *testing.T) {
	t.Parallel()

	for failure, want := range map[error]string{github.ErrIncomplete: "its repository has too many files to list them", github.ErrNotFound: "there is no action.yml at one of the two commits"} {
		source := newGitHub(only(nodeAction), only(nodeAction))
		source.failures["tree new"] = failure
		if got := examine(t, source, update("acme/tools")); got.Unreadable != want {
			t.Errorf("%v: %+v", failure, got)
		}
	}
}

func TestBranches(t *testing.T) {
	t.Parallel()

	const feature = "feature"
	var many []string
	for number := range 40 {
		many = append(many, fmt.Sprintf("v%d", number))
	}
	for name, test := range map[string]struct {
		branches    []string
		contains    string
		branch, not string
	}{
		"default branch":             {[]string{"main"}, "main", "main", ""},
		"release branch":             {[]string{"main", "releases/v1"}, "releases/v1", "releases/v1", ""},
		"nowhere, only in a fork":    {[]string{"main", "releases/v1", feature}, "", "", "the default branch and 1 release branches"},
		"only a branch under review": {[]string{"main", feature}, feature, "", "the default branch and 0 release branches"},
		"starts like the default":    {[]string{"main-next"}, "main-next", "", "the default branch and 0 release branches"},
		"last of those looked at":    {many, "v29", "v29", ""},
		"beyond the limit":           {many, "v30", "", "the default branch and 30 of 40 release branches"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			source := newGitHub(only(nodeAction), only(nodeAction))
			source.branches, source.contains = test.branches, map[string][]string{"head of " + test.contains: {"new"}}
			if got := examine(t, source, update("acme/tools")); got.Branch != test.branch || got.NotFoundOn != test.not {
				t.Errorf("got %+v", got)
			}
		})
	}
	for name, want := range map[string]bool{
		"release": true, "releases": true, "releases/v3": true, "release/2.1": true, "release-4": true, "v4": true, "V4.x": true, "4.2": true, "stable": true, "support/1.x": true, "4-x": true,
		"v3_fix": false, "release-please--branches--main": false, "released": false, "dependabot/v1": false, "v4-graphql": false, "users/v1": false, "": false,
	} {
		source := newGitHub(only(nodeAction), only(nodeAction))
		source.branches, source.contains = []string{name}, map[string][]string{"head of " + name: {"new"}}
		if got := examine(t, source, update("acme/tools")); (got.Branch == name && name != "") != want {
			t.Errorf("%q: %+v", name, got)
		}
	}
	source := newGitHub(only(nodeAction), only(nodeAction))
	source.contains, source.failures["contains"] = nil, github.ErrNotFound
	if got := examine(t, source, update("acme/tools")); got.Branch != "" {
		t.Errorf("a commit GitHub does not know: %+v", got)
	}
}

func TestOldTagIsGone(t *testing.T) {
	t.Parallel()

	source := newGitHub(only(nodeAction), only(nodeAction))
	delete(source.tags, "v1.2.3")
	if got := examine(t, source, update("acme/tools")); got.ReplacedCommit != "" || got.Branch != "main" {
		t.Errorf("got %+v", got)
	}
}

func TestFailuresAreNotRemembered(t *testing.T) {
	t.Parallel()

	for _, step := range []string{"repository", "tree old", "tree new", "blob", "tag", "branches main", "branches ", "contains"} {
		source := newGitHub(only(nodeAction), only(nodeAction))
		source.files["new"]["README"] = ""
		if step == "branches " {
			source.contains = nil
		}
		source.failures[step] = errDown
		enricher := &action.Enricher{GitHub: source}
		snapshot := facts.Snapshot{Updates: []facts.Update{update("acme/tools")}}
		if err := enricher.Enrich(t.Context(), &snapshot); !errors.Is(err, errDown) || snapshot.Updates[0].Action != nil {
			t.Errorf("%s: %v, %+v", step, err, snapshot.Updates[0].Action)
		}
		delete(source.failures, step)
		if err := enricher.Enrich(t.Context(), &snapshot); err != nil || snapshot.Updates[0].Action == nil {
			t.Errorf("%s: the second attempt: %v", step, err)
		}
	}
}

func TestCommitsAreReadOnceAndBranchesEveryTime(t *testing.T) {
	t.Parallel()

	source := newGitHub(only(nodeAction), only(nodeAction))
	enricher := &action.Enricher{GitHub: source}
	if enricher.Name() == "" {
		t.Error("the enricher has no name")
	}
	for range 3 {
		snapshot := facts.Snapshot{Updates: []facts.Update{update("acme/tools")}}
		if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
			t.Fatal(err)
		}
	}
	if source.calls["tree new"] != 1 || source.calls["contains"] != 3 || source.calls["tag"] != 3 {
		t.Errorf("calls = %v", source.calls)
	}
	for number := range 501 {
		changed := update("acme/tools")
		changed.OldDigest = fmt.Sprintf("old%d", number)
		source.files[changed.OldDigest] = only(nodeAction)
		snapshot := facts.Snapshot{Updates: []facts.Update{changed}}
		if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := facts.Snapshot{Updates: []facts.Update{update("acme/tools")}}
	if err := enricher.Enrich(t.Context(), &snapshot); err != nil || source.calls["tree old"] != 2 {
		t.Errorf("what is remembered has no limit: %v", source.calls["tree old"])
	}
}
