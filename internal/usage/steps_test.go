package usage_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/usage"
)

// shownWorkflow marks with a bar what surrounds the steps that use the action.
const shownWorkflow = `|name: CI
|on:
|  push:
|permissions:
|  contents: none
|env:
|  A: 1
|jobs:
   publish:
     permissions:
       id-token: write
     steps:
       - uses: acme/other@new # v1.2.4
|  test:
|    needs: publish
|    runs-on: [self-hosted, old]
|    permissions:
|      contents: read
|    env:
|      TOOLS_STORE: redis
|    services:
|      db: {image: postgres}
|    strategy:
|      matrix: {store: [a, b]}
|    steps:
       - id: pick
         run: echo store=x
|      - name: Setup
|        uses: acme/tools@new # v1.2.4
|        with:
|          script: |
|            one
|            two
       - uses: acme/tools@old # v1.2.3
         with: {a: 1}
|      - uses: "acme/tools@new" # v1.2.4
       - run: acme/tools@new
|    defaults:
|      run: {shell: bash}
   later:
     steps: [{run: make}]
|defaults:
|  run: {working-directory: src}
`

func TestAStepIsShownWithWhatSurroundsIt(t *testing.T) {
	t.Parallel()

	var text []string
	var want []int
	for index, line := range strings.Split(strings.TrimSuffix(shownWorkflow, "\n"), "\n") {
		if shown, marked := strings.CutPrefix(line, "|"); marked {
			want, text = append(want, index+1), append(text, shown)
			continue
		}
		text = append(text, strings.TrimPrefix(line, " "))
	}
	content := []byte(strings.Join(text, "\n"))
	update := facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", NewVersion: "v1.2.4", NewDigest: "new"}
	if got := usage.Settings(".github/workflows/ci.yml", content, update); !slices.Equal(got, want) {
		t.Errorf("lines = %v, want %v", got, want)
	}
	update.Package = "acme/unused"
	if got := usage.Settings(".github/workflows/ci.yml", content, update); len(got) != 0 {
		t.Errorf("lines of an action that is not used = %v", got)
	}
}

func TestWorkflowsThatAreNotOne(t *testing.T) {
	t.Parallel()

	update := facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", NewDigest: "new"}
	for _, content := range []string{"", "a", "jobs:", "jobs: [a]", "jobs: {a: 1}", "jobs: {a: {steps: 1}}", "jobs: {a: {steps: [1, [uses, acme/tools@new]]}}", "steps: [{uses: acme/tools@new}]", "a: ["} {
		if got := usage.Settings("ci.yml", []byte(content), update); len(got) != 0 {
			t.Errorf("%q: %v", content, got)
		}
	}
}

func TestKeysAboveALine(t *testing.T) {
	t.Parallel()

	const workflow = "a: 1\njobs:\n  one:\n    steps:\n      - name: x\n        with:\n          b: 1\n  two:\n    c: |\n      d\n"
	for line, want := range map[int][]int{1: {1}, 5: {2, 3, 4, 5}, 7: {2, 3, 4, 5, 6, 7}, 10: {2, 8, 9, 10}, 99: nil} {
		if got := usage.Keys([]byte(workflow), []int{line}); !slices.Equal(got, want) {
			t.Errorf("line %d: %v, want %v", line, got, want)
		}
	}
}

func TestKeysAtTheEdges(t *testing.T) {
	t.Parallel()

	deep := strings.Repeat(" ", 100)
	for content, test := range map[string]struct {
		line int
		want []int
	}{
		"a:\n  -\n    -1":                     {3, []int{1, 2}},
		"a: |":                                {1, []int{1}},
		"a: |\n\n":                            {1, []int{1, 3}},
		"a:\n  -\n\n" + deep + "b: 1":         {4, []int{1, 2, 4}},
		"a:\n  -\n# - c\n    b: 1\n  -\n   c": {4, []int{1, 2, 4}},
	} {
		if got := usage.Keys([]byte(content), []int{test.line}); !slices.Equal(got, test.want) {
			t.Errorf("%q: %v, want %v", content, got, test.want)
		}
	}
}

// TestStepsThatGetTheVersionOfATool shows the steps of the action that the
// version of a tool is passed to, whatever commit of it a step names.
func TestStepsThatGetTheVersionOfATool(t *testing.T) {
	t.Parallel()

	const workflow = `name: Release
jobs:
  sign:
    permissions: {id-token: write}
    steps:
      - uses: acme/checkout@aaa # v7.0.1
      - uses: Acme/Setup-Tool@bbb # v4.0.0
        with:
          tool-version: v1.2.4
      - uses: acme/setup-tool/sub@bbb # v4.0.0
      - uses: acme/setup-tool@ccc # v3.9.0
      - run: acme/setup-tool@bbb
      - uses: acme/setup-tool
  other:
    steps:
      - uses: acme/setup-toolbox@bbb
`
	update := facts.Update{
		Datasource: facts.GitHubReleases, Package: "acme/tool", NewVersion: "v1.2.4",
		Tool: &facts.ToolInput{Action: "acme/setup-tool", Input: "tool-version", ReleaseTag: facts.DefaultToolTag},
	}
	if got, want := usage.Settings(".github/workflows/release.yml", []byte(workflow), update), []int{1, 2, 3, 4, 5, 7, 8, 9, 11}; !slices.Equal(got, want) {
		t.Errorf("lines = %v, want %v", got, want)
	}
	update.Tool.Action = "acme/unused"
	if got := usage.Settings(".github/workflows/release.yml", []byte(workflow), update); len(got) != 0 {
		t.Errorf("lines of an action that is not used = %v", got)
	}
}
