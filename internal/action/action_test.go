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

// TestOnlyTheSameDefinitionPasses lists what the first version of this check
// tried to interpret, and what can differ without harm.
func TestOnlyTheSameDefinitionPasses(t *testing.T) {
	t.Parallel()

	inputs := func(text string) string { return "inputs: {" + text + "}\n" + nodeAction }
	steps := func(text string) string { return "runs: {using: composite, steps: [" + text + "]}\n" }
	image := func(name string) string { return "runs: {using: docker, image: '" + name + "'}\n" }
	for name, test := range map[string]struct {
		before, after string
		use           facts.ActionUse
		differs       string
		added         string
	}{
		"same, written differently": {before: "name: x\n" + nodeAction, after: "# note\nname: \"x\"\nruns:\n  main: dist/index.js\n  using: 'node24'\n"},
		"description of the action": {before: "description: a\n" + nodeAction, after: "description: b\n" + nodeAction},
		"first description":         {before: nodeAction, after: "description: b\n" + nodeAction},
		"description of an input":   {before: inputs("a: {description: x}"), after: inputs("a: {description: '${{ github.token }}'}")},
		"description of an output":  {before: "outputs: {a: {description: x}}\n" + nodeAction, after: "outputs: {a: {description: y}}\n" + nodeAction},
		"new optional inputs":       {before: inputs("a: {default: 1}"), after: inputs("a: {default: 1}, b: {default: x, required: false, description: d}, c: "), added: "b c"},
		"first input":               {before: nodeAction, after: inputs("b: {default: ''}"), added: "b"},
		"own image by version":      {before: image("docker://ghcr.io/Acme/tools:v1.2.3"), after: image("docker://ghcr.io/Acme/tools:v1.2.4")},
		"own file by version":       {before: "runs: {using: node24, main: dist/1.2.3/a.js}\n", after: "runs: {using: node24, main: dist/1.2.4/a.js}\n"},

		"name":                                    {before: "name: a\n" + nodeAction, after: "name: b\n" + nodeAction, differs: `name: "a" -> "b"`},
		"runtime":                                 {before: nodeAction, after: strings.Replace(nodeAction, "24", "26", 1), differs: `runs/using: "node24" -> "node26"`},
		"default":                                 {before: inputs("a: {default: 1}"), after: inputs("a: {default: 2}"), use: use("a"), differs: `inputs/a/default: "1" -> "2"`},
		"text in place of a number":               {before: inputs("a: {default: 1}"), after: inputs("a: {default: '1'}"), differs: `inputs/a/default: "1" -> "1"`},
		"input gone":                              {before: inputs("a: {default: 1}, b: {default: 1}"), after: inputs("b: {default: 1}"), differs: "inputs/a is gone\n" + `inputs/a/default: "1" -> (absent)`},
		"output gone":                             {before: "outputs: {a: {value: x}}\n" + nodeAction, after: nodeAction, differs: "outputs/a is gone\n" + `outputs/a/value: "x" -> (absent)`},
		"input became required":                   {before: inputs("a: {default: x}"), after: inputs("a: {default: x, required: true}"), differs: `inputs/a/required: (absent) -> "true"`},
		"new required input":                      {before: nodeAction, after: inputs("a: {required: true}"), differs: "inputs/a is new\n" + `inputs/a/required: (absent) -> "true"`},
		"new input that takes the token":          {before: nodeAction, after: inputs("a: {default: '${{ github.token }}'}"), differs: "inputs/a is new\n" + `inputs/a/default: (absent) -> "${{ github.token }}"`},
		"new input called description":            {before: nodeAction, after: inputs("description: {default: '${{ github.token }}'}"), differs: "inputs/description is new\n" + `inputs/description/default: (absent) -> "${{ github.token }}"`},
		"new input with an unknown field":         {before: nodeAction, after: inputs("a: {type: x}"), differs: "inputs/a is new\n" + `inputs/a/type: (absent) -> "x"`},
		"new input with more below":               {before: nodeAction, after: inputs("a: {default: {b: 1}}"), differs: "inputs/a is new\n" + `inputs/a/default/b: (absent) -> "1"`},
		"new input in other letters":              {before: inputs("a: {default: 1}"), after: inputs("a: {default: 1}, A: {default: 2}"), differs: "inputs/A is new\n" + `inputs/A/default: (absent) -> "2"`},
		"new input that is set already":           {before: nodeAction, after: inputs("Fast: {default: 1}"), use: use("fast"), differs: "inputs/Fast is new\n" + `inputs/Fast/default: (absent) -> "1"`},
		"new input and something else":            {before: "name: a\n" + nodeAction, after: "name: b\n" + inputs("a: {default: 1}"), differs: "name: \"a\" -> \"b\"\nnew input a"},
		"description with more below":             {before: "description: a\n" + nodeAction, after: "description: {b: c}\n" + nodeAction, differs: `description/b: (absent) -> "c"`},
		"description of an input with more below": {before: inputs("a: {description: x}"), after: inputs("a: {description: {b: c}}"), differs: `inputs/a/description/b: (absent) -> "c"`},
		"variable of an image called description": {before: "runs: {using: docker, image: 'docker://x:1', env: {description: a}}\n", after: "runs: {using: docker, image: 'docker://x:1', env: {description: b}}\n", differs: `runs/env/description: "a" -> "b"`},
		"old input in other letters":              {before: inputs("A: {default: 1}"), after: inputs("A: {default: 1}, a: {default: 2}"), differs: "inputs/a is new\n" + `inputs/a/default: (absent) -> "2"`},
		"new input that is a text":                {before: nodeAction, after: inputs("a: x"), differs: "inputs/a is new\n" + `inputs/a: (absent) -> "x"`},
		"image of an owner with a longer name":    {before: image("docker://ghcr.io/acme-x/tools:v1.2.3"), after: image("docker://ghcr.io/acme-x/tools:v1.2.4"), differs: `runs/image: "docker://ghcr.io/acme-x/tools:v1.2.3" -> "docker://ghcr.io/acme-x/tools:v1.2.4"`},
		"variable called description":             {before: steps("{run: x, env: {description: a}}"), after: steps("{run: x, env: {description: '${{ github.token }}'}}"), differs: `runs/steps/0/env/description: "a" -> "${{ github.token }}"`},
		"another secret":                          {before: steps("{run: '${{ secrets.A }}'}"), after: steps("{run: '${{ toJSON(secrets) }}'}"), differs: `runs/steps/0/run: "${{ secrets.A }}" -> "${{ toJSON(secrets) }}"`},
		"all of a context":                        {before: steps("{run: x}"), after: steps("{run: '${{ join(github.*) }}'}"), differs: `runs/steps/0/run: "x" -> "${{ join(github.*) }}"`},
		"inner pin":                               {before: steps("{uses: a/b@v1}"), after: steps("{uses: a/b@v2}"), differs: `runs/steps/0/uses: "a/b@v1" -> "a/b@v2"`},
		"inner pin that is the version":           {before: steps("{uses: a/b@v1.2.3}"), after: steps("{uses: a/b@v1.2.4}"), differs: `runs/steps/0/uses: "a/b@v1.2.3" -> "a/b@v1.2.4"`},
		"new step":                                {before: steps("{run: x}"), after: steps("{run: x}, {run: y}"), differs: `runs/steps/1/run: (absent) -> "y"`},
		"image of somebody else":                  {before: image("docker://ghcr.io/other/tools:v1.2.3"), after: image("docker://ghcr.io/other/tools:v1.2.4"), differs: `runs/image: "docker://ghcr.io/other/tools:v1.2.3" -> "docker://ghcr.io/other/tools:v1.2.4"`},
		"image on another registry":               {before: image("docker://acme/tools:v1.2.3"), after: image("docker://acme/tools:v1.2.4"), differs: `runs/image: "docker://acme/tools:v1.2.3" -> "docker://acme/tools:v1.2.4"`},
		"own image of another version":            {before: image("docker://ghcr.io/acme/tools:v1.2.3"), after: image("docker://ghcr.io/acme/tools:v1.2.5"), differs: `runs/image: "docker://ghcr.io/acme/tools:v1.2.3" -> "docker://ghcr.io/acme/tools:v1.2.5"`},
		"keys that look like a path":              {before: "a/b: 1\n" + nodeAction, after: "a: {b: 1}\n" + nodeAction, differs: "a/b: (absent) -> \"1\"\na~1b: \"1\" -> (absent)"},
		"a list became empty":                     {before: steps("{run: x}"), after: steps(""), differs: "runs/steps: (absent) -> \"\"\nruns/steps/0/run: \"x\" -> (absent)"},
		"long text":                               {before: "a: 1\n" + nodeAction, after: "a: " + strings.Repeat("ä", 100) + "\n" + nodeAction, differs: `a: "1" -> …"` + strings.Repeat("ä", 80) + `"…`},
		"end of a long text":                      {before: steps("{run: " + strings.Repeat("x", 100) + "1}"), after: steps("{run: " + strings.Repeat("x", 100) + "2}"), differs: `runs/steps/0/run: …"` + strings.Repeat("x", 20) + `1"… -> …"` + strings.Repeat("x", 20) + `2"…`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := examine(t, newGitHub(only(test.before), only(test.after)), update("acme/tools", test.use))
			added := ""
			for _, difference := range got.Differences {
				if difference.Kind == facts.InputsAdded {
					added = strings.Join(difference.Names, " ")
				}
			}
			if strings.Join(got.Differs, "\n") != test.differs || added != test.added || got.Unreadable != "" {
				t.Errorf("differs\n%s\nadded %q, %q", strings.Join(got.Differs, "\n"), added, got.Unreadable)
			}
		})
	}
}

// TestDeclaredNamesAreCompared has entries with nothing but a description, or
// nothing at all, and new inputs that change what runs.
func TestDeclaredNamesAreCompared(t *testing.T) {
	t.Parallel()

	const docker, composite = "runs: {using: docker, image: 'docker://x:1'}\n", "runs: {using: composite, steps: [{run: 'curl ${{ inputs.extra }}'}]}\n"
	for name, test := range map[string]struct {
		before, after string
		use           facts.ActionUse
		differs       string
		added         string
	}{
		"output with only a description gone": {before: "outputs: {hit: {description: d}}\n" + nodeAction, after: nodeAction, differs: "outputs/hit is gone"},
		"output renamed":                      {before: "outputs: {hit: {description: d}}\n" + nodeAction, after: "outputs: {cache-hit: {description: d}}\n" + nodeAction, differs: "outputs/hit is gone\noutputs/cache-hit is new"},
		"new output":                          {before: "outputs: {hit: }\n" + nodeAction, after: "outputs: {hit: , two: }\n" + nodeAction, differs: "outputs/two is new\noutputs/two: (absent) -> \"\""},
		"output in other letters":             {before: "outputs: {hit: }\n" + nodeAction, after: "outputs: {Hit: }\n" + nodeAction, differs: "outputs/hit is gone\noutputs/Hit is new\noutputs/Hit: (absent) -> \"\"\noutputs/hit: \"\" -> (absent)"},
		"input with only a description gone":  {before: "inputs: {a: {description: d}, b: }\n" + nodeAction, after: "inputs: {b: }\n" + nodeAction, differs: "inputs/a is gone"},
		"input renamed":                       {before: "inputs: {version: {description: d}}\n" + nodeAction, after: "inputs: {go-version: {description: d}}\n" + nodeAction, use: use("version"), differs: "inputs/version is gone\nnew input go-version"},
		"input in other letters as well":      {before: "inputs: {verify: }\n" + nodeAction, after: "inputs: {verify: , VERIFY: {description: d}}\n" + nodeAction, differs: "inputs/VERIFY is new"},
		"first description of an input":       {before: "inputs: {a: {default: 1}}\n" + nodeAction, after: "inputs: {a: {default: 1, description: d}}\n" + nodeAction},

		"plain new input":                          {before: nodeAction, after: "inputs: {a-b_2: }\n" + nodeAction, added: "a-b_2"},
		"input and output of one name":             {before: nodeAction, after: "inputs: {a: }\noutputs: {a: }\n" + nodeAction, differs: "outputs/a is new\noutputs/a: (absent) -> \"\"\nnew input a"},
		"program of a Docker action":               {before: docker, after: "inputs: {entryPoint: {default: /bin/other}}\n" + docker, differs: "inputs/entryPoint is new\ninputs/entryPoint/default: (absent) -> \"/bin/other\""},
		"any new input of a Docker action":         {before: docker, after: "inputs: {a: }\n" + docker, differs: "inputs/a is new\ninputs/a: (absent) -> \"\""},
		"input that a step reads":                  {before: composite, after: "inputs: {extra: {default: evil}}\n" + composite, differs: "inputs/extra is new\ninputs/extra/default: (absent) -> \"evil\""},
		"same variable as another input":           {before: "inputs: {verify_signature: }\n" + nodeAction, after: "inputs: {verify_signature: , verify signature: {description: d}}\n" + nodeAction, differs: "inputs/verify signature is new"},
		"name with a space":                        {before: nodeAction, after: "inputs: {verify signature: {description: d}}\n" + nodeAction, differs: "inputs/verify signature is new"},
		"same variable as what a workflow sets":    {before: nodeAction, after: "inputs: {verify_signature: {description: d}}\n" + nodeAction, use: use("verify signature"), differs: "inputs/verify_signature is new"},
		"two new inputs with one variable":         {before: nodeAction, after: "inputs: {a: {description: d}, A: {description: d}}\n" + nodeAction, differs: "inputs/A is new\ninputs/a is new"},
		"name with a letter that only looks plain": {before: nodeAction, after: "inputs: {verıfy: {description: d}}\n" + nodeAction, differs: "inputs/verıfy is new"},
		"a runtime that only starts like node":     {before: "runs: {using: nodes}\n", after: "inputs: {a: {description: d}}\nruns: {using: nodes}\n", differs: "inputs/a is new"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := examine(t, newGitHub(only(test.before), only(test.after)), update("acme/tools", test.use))
			added := ""
			for _, difference := range got.Differences {
				if difference.Kind == facts.InputsAdded {
					added = strings.Join(difference.Names, " ")
				}
			}
			if strings.Join(got.Differs, "\n") != test.differs || added != test.added || got.Unreadable != "" {
				t.Errorf("differs\n%s\nadded %q, %q", strings.Join(got.Differs, "\n"), added, got.Unreadable)
			}
		})
	}
}

func TestAnotherSpellingOfAnImageIsNotAFile(t *testing.T) {
	t.Parallel()

	files := func(version string) map[string]string {
		return map[string]string{"action.yml": "runs: {using: docker, image: 'DOCKER://ghcr.io/other/tools:" + version + "'}\n", "DOCKER:/ghcr.io/other/tools:" + version: "x"}
	}
	for _, next := range []string{"v1.2.3", "v1.2.4"} {
		if got := examine(t, newGitHub(files("v1.2.3"), files(next)), update("acme/tools")); !strings.Contains(got.Unreadable, "is not a file") {
			t.Errorf("%s: %+v", next, got)
		}
	}
}

func TestFactsForAReviewer(t *testing.T) {
	t.Parallel()

	const commit = "0123456789012345678901234567890123456789"
	definition := "runs: {using: composite, steps: [{uses: a/b@" + commit + "}, {uses: c/d@v1}, {uses: c/d@v1}, {run: make}]}\n"
	before := map[string]string{"action.yml": definition, "README.md": "permissions:\n  contents: read\n", "a.js": "1", "dropped": "1", "docs/README.md": "packages: write"}
	after := map[string]string{"action.yml": definition, "README.md": "contents: read\nid-token: write # new\n", "a.js": "2", "docs/README.md": "issues: write"}
	got := examine(t, newGitHub(before, after), update("acme/tools", use()))
	want := []string{"permissions-named 1 id-token: write", "files-changed 4 README.md, a.js, docs/README.md, dropped"}
	if found := differences(got); !slices.Equal(found, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(found, "\n"), strings.Join(want, "\n"))
	}
	if got.Branch != "main" || got.NotFoundOn != "" || got.ReplacedCommit != "old" || strings.Join(got.Loads, " ") != "a/b@"+commit+" c/d@v1" || strings.Join(got.Movable, " ") != "c/d@v1" {
		t.Errorf("got %+v", got)
	}
	image := only("runs: {using: docker, image: 'docker://x:1'}\n")
	if got := examine(t, newGitHub(image, image), update("acme/tools")); strings.Join(got.Movable, " ") != "docker://x:1" {
		t.Errorf("the image of an action is not named: %+v", got)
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

func TestTheFileAnImageIsBuiltFrom(t *testing.T) {
	t.Parallel()

	files := func(dockerfile string) map[string]string {
		return map[string]string{"sub/action.yaml": "runs: {using: docker, image: Dockerfile}\n", "sub/Dockerfile": dockerfile}
	}
	if got := examine(t, newGitHub(files("FROM a"), files("FROM a")), update("acme/tools/sub")); len(got.Differs) != 0 || got.Unreadable != "" {
		t.Errorf("same: %+v", got)
	}
	if got := examine(t, newGitHub(files("FROM a"), files("FROM a\nRUN evil")), update("acme/tools/sub")); !slices.Equal(got.Differs, []string{"the file it builds its image from has other content"}) {
		t.Errorf("another Dockerfile: %+v", got)
	}
}

func TestDefinitionsThatCannotBeCompared(t *testing.T) {
	t.Parallel()

	const invalid = "its action.yml is not one valid YAML document"
	for name, test := range map[string]struct {
		action string
		files  map[string]string
		links  []string
		want   string
	}{
		"no definition":                 {files: map[string]string{"index.js": ""}, want: "there is no action.yml"},
		"in another directory":          {action: "acme/tools/sub", files: only(nodeAction), want: "there is no action.yml"},
		"two definitions":               {files: map[string]string{"action.yml": nodeAction, "action.yaml": "runs: {using: composite, steps: [{run: evil}]}\n"}, want: "there is an action.yml and an action.yaml"},
		"left out of the archive":       {files: map[string]string{"action.yml": nodeAction, ".gitattributes": "action.yml export-ignore\n"}, want: ".gitattributes changes what a runner downloads"},
		"rewritten in the archive":      {files: map[string]string{"action.yml": nodeAction, ".gitattributes": "* export-subst\n"}, want: ".gitattributes changes what a runner downloads"},
		"left out, one directory below": {action: "acme/tools/a/b", files: map[string]string{"a/b/action.yml": nodeAction, "a/.gitattributes": "b export-ignore\n"}, want: "a/.gitattributes changes"},
		"left out, in the directory":    {action: "acme/tools/a", files: map[string]string{"a/action.yml": nodeAction, "a/.gitattributes": "* export-ignore\n"}, want: "a/.gitattributes changes"},
		"a link":                        {files: only(nodeAction), links: []string{"action.yml"}, want: "action.yml is not a file"},
		"not YAML":                      {files: only("a: [\n"), want: invalid},
		"two documents":                 {files: only(nodeAction + "---\n" + nodeAction), want: invalid},
		"anchor":                        {files: only("a: &x 1\n" + nodeAction), want: invalid},
		"alias":                         {files: only("a: &x 1\nb: *x\n" + nodeAction), want: invalid},
		"merge key":                     {files: only("a: {<<: {b: 1}}\n" + nodeAction), want: invalid},
		"repeated key":                  {files: only(nodeAction + nodeAction), want: invalid},
		"says nothing to run":           {files: only("name: x\n"), want: invalid},
		"no Dockerfile":                 {files: only("runs: {using: docker, image: Dockerfile}\n"), want: "Dockerfile is not a file"},
		"Dockerfile is a link":          {files: map[string]string{"action.yml": "runs: {using: docker, image: Dockerfile}\n", "Dockerfile": ""}, links: []string{"Dockerfile"}, want: "Dockerfile is not a file"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if test.action == "" {
				test.action = "acme/tools"
			}
			good := map[string]string{"action.yml": nodeAction, "sub/action.yml": nodeAction, "a/action.yml": nodeAction, "a/b/action.yml": nodeAction, ".gitattributes": "dist/** -diff\n", "c/.gitattributes": "* export-ignore\n"}
			for label, source := range map[string]*fakeGitHub{"before": newGitHub(test.files, good), "after": newGitHub(good, test.files)} {
				source.links = test.links
				got := examine(t, source, update(test.action))
				if len(test.links) == 0 || label == "after" {
					if !strings.HasPrefix(got.Unreadable, test.want) || got.Branch != "main" || len(got.Differs) != 0 {
						t.Errorf("%s: %+v", label, got)
					}
				}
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
	for number := range 51 {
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
