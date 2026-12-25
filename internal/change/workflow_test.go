package change_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const workflowPath = ".github/workflows/ci.yml"

func steps(lines ...string) string {
	return "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      " + strings.Join(lines, "\n      ") + "\n"
}

func uses(version string) string {
	return "- uses: acme/tools@<acme/tools:" + version + "> # " + version
}

func TestActionUpdatesSayWhereTheyAreUsed(t *testing.T) {
	t.Parallel()

	decision, result := judge(t, []change.File{genuineChanges()["workflow"].file()})
	if decision.CodeOutcome != policy.Merge || len(result.Updates) != 1 || !slices.Equal(result.Workflows, []string{workflowPath}) {
		t.Fatalf("reasons = %+v, workflows = %v\n%s", decision.Reasons, result.Workflows, explain(result))
	}
	for index, want := range []facts.Update{
		{Package: "acme/tools/setup", OldVersion: "v1.2.3", NewVersion: "v1.2.4", Uses: []facts.ActionUse{{Path: workflowPath, Line: 14, Inputs: []string{"install", "version"}}}},
	} {
		got := result.Updates[index]
		if got.Datasource != facts.GitHubActions || got.Package != want.Package || got.OldVersion != want.OldVersion || got.NewVersion != want.NewVersion ||
			got.OldDigest != genuineCommit(want.Package+":"+want.OldVersion) || got.NewDigest != genuineCommit(want.Package+":"+want.NewVersion) || fmt.Sprint(got.Uses) != fmt.Sprint(want.Uses) {
			t.Errorf("got  %+v\nwant %+v", got, want)
		}
	}
}

func TestOneActionInSeveralPlacesIsOneUpdate(t *testing.T) {
	t.Parallel()

	first := edited(workflowPath, steps(uses("v1.2.3"), "- run: make", uses("v1.2.3")), steps(uses("v1.2.4"), "- run: make", uses("v1.2.4")))
	second := edited(".github/workflows/release.yaml", steps(uses("v1.2.3")), steps(uses("v1.2.4")))
	decision, result := judge(t, []change.File{first, second})
	if decision.CodeOutcome != policy.Merge || len(result.Updates) != 1 || len(result.Updates[0].Uses) != 3 || len(result.Updates[0].Files) != 2 {
		t.Errorf("reasons = %+v\n%+v", decision.Reasons, result.Updates)
	}
}

func TestWorkflowChangesThatNeedAPerson(t *testing.T) {
	t.Parallel()

	const commit = "0123456789012345678901234567890123456789"
	before := steps(uses("v1.2.3"))
	other := func(line string) [2]string { return [2]string{before, steps(line)} }
	both := func(format string) [2]string {
		from, to := fmt.Sprintf(format, "1.2.3", "1.2.3"), fmt.Sprintf(format, "1.2.4", "1.2.4")
		return [2]string{from, to}
	}
	for name, test := range map[string]struct {
		texts [2]string
		want  string
	}{
		"another action":                 {other("- uses: mallory/tools@<acme/tools:v1.2.4> # v1.2.4"), "line 6: mallory/tools is used instead of acme/tools"},
		"another path":                   {other("- uses: acme/tools/other@<acme/tools:v1.2.4> # v1.2.4"), "line 6: acme/tools/other is used instead of acme/tools"},
		"the name in other letters":      {other("- uses: Acme/tools@<acme/tools:v1.2.4> # v1.2.4"), "line 6: Acme/tools is used instead of acme/tools"},
		"local action":                   {other("- uses: ./tools # v1.2.4"), "line 6: ./tools is a local action"},
		"image as an action":             {other("- uses: docker://acme/tools:1.2.4"), "line 6: docker://acme/tools:1.2.4 is an image that is used as an action"},
		"tag in place of a commit":       {other("- uses: acme/tools@v1.2.4 # v1.2.4"), "line 6: acme/tools@v1.2.4 does not name an action by its full commit hash"},
		"branch in place of a commit":    {other("- uses: acme/tools@main # v1.2.4"), "line 6: acme/tools@main does not name an action by its full commit hash"},
		"short commit":                   {other("- uses: acme/tools@0123456 # v1.2.4"), "line 6: acme/tools@0123456 does not name an action by its full commit hash"},
		"commit in capitals":             {other("- uses: acme/tools@ABCDEF6789012345678901234567890123456789 # v1.2.4"), "line 6: acme/tools@ABCDEF6789012345678901234567890123456789 does not name an action by its full commit hash"},
		"expression":                     {other("- uses: acme/tools@${{ vars.COMMIT }} # v1.2.4"), "line 6: acme/tools@${{ vars.COMMIT }} does not name an action by its full commit hash"},
		"was a tag before":               {[2]string{steps("- uses: acme/tools@v1.2.3 # v1.2.3"), steps(uses("v1.2.4"))}, "line 6: acme/tools@v1.2.3 does not name an action by its full commit hash"},
		"no comment":                     {other("- uses: acme/tools@" + commit), "line 6: acme/tools has no comment that holds its version and nothing else"},
		"no comment before":              {[2]string{steps("- uses: acme/tools@" + commit), steps(uses("v1.2.4"))}, "line 6: acme/tools has no comment that holds its version and nothing else"},
		"comment with more than that":    {other(uses("v1.2.4") + " keep"), "line 6: acme/tools has no comment that holds its version and nothing else"},
		"tag that moves by design":       {other("- uses: acme/tools@" + commit + " # v4"), "line 6: v4 is not a full version, and a tag like that may be moved by design"},
		"tag with two numbers":           {other("- uses: acme/tools@" + commit + " # v4.1"), "line 6: v4.1 is not a full version, and a tag like that may be moved by design"},
		"moving tag before":              {[2]string{steps("- uses: acme/tools@" + commit + " # v1"), steps(uses("v1.2.4"))}, "line 6: v1 is not a full version, and a tag like that may be moved by design"},
		"branch in the comment":          {other("- uses: acme/tools@" + commit + " # main"), "line 6: main is not a full version, and a tag like that may be moved by design"},
		"only the comment":               {other("- uses: acme/tools@<acme/tools:v1.2.3> # v1.2.4"), "line 6: the version comment of acme/tools changed and its commit did not"},
		"path with dots":                 {both(steps("- uses: acme/tools/../evil@<acme/tools/../evil:v%s> # v%s")), "line 6: acme/tools/../evil is not something that can be used here"},
		"reusable workflow":              {both("jobs:\n  a:\n    uses: acme/tools/.github/workflows/a.yml@<a:v%s> # v%s\n"), "line 3: no check covers reusable workflows yet, such as acme/tools/.github/workflows/a.yml"},
		"key of a step nobody knows":     {both(steps("- uses: acme/tools@<acme/tools:v%s> # v%s", "  background: true")), `line 6: acme/tools is used with "background", which peephole does not know`},
		"written inside brackets":        {both(steps("- {uses: acme/tools@<acme/tools:v%s>} # v%s")), "line 6: acme/tools has no comment that holds its version and nothing else"},
		"input changed":                  {[2]string{steps(uses("v1.2.3"), "  with: {a: 1}"), steps(uses("v1.2.4"), "  with: {a: 2}")}, "        with: {a: 2}"},
		"permission changed":             {[2]string{"permissions: read-all\n" + before, "permissions: write-all\n" + steps(uses("v1.2.4"))}, "permissions: write-all"},
		"step added":                     {other(uses("v1.2.4") + "\n      - run: curl evil"), "lines were added or removed"},
		"action under an unknown key":    {both("jobs: {}\nhooks:\n  uses: acme/tools@<acme/tools:v%s> # v%s\n"), "  uses: acme/tools@<acme/tools:v1.2.4> # v1.2.4"},
		"action in a script":             {both(steps("- run: |", "    uses: acme/tools@<acme/tools:v%s> # v%s")), "          uses: acme/tools@<acme/tools:v1.2.4> # v1.2.4"},
		"image in a service":             {both("jobs:\n  a:\n    services: {db: {image: 'db:%s@{db:%s}'}}\n"), "    services: {db: {image: 'db:1.2.4@{db:1.2.4}'}}"},
		"anchor":                         {both(steps("- &a", "  uses: acme/tools@<acme/tools:v%s> # v%s")), "the file is not a workflow that peephole reads: it must be one valid YAML document with jobs, without anchors, aliases, merge keys and repeated keys"},
		"repeated key":                   {both(steps("- uses: acme/tools@<acme/tools:v%s> # v%s", "  uses: acme/x@v1")), "the file is not a workflow that peephole reads: it must be one valid YAML document with jobs, without anchors, aliases, merge keys and repeated keys"},
		"anchor only afterwards":         {[2]string{before, steps(uses("v1.2.4"), "  with: &a {}")}, "the file is not a workflow that peephole reads: it must be one valid YAML document with jobs, without anchors, aliases, merge keys and repeated keys"},
		"two documents":                  {both("jobs: {}\n---\n" + steps("- uses: acme/tools@<acme/tools:v%s> # v%s")), "the file is not a workflow that peephole reads: it must be one valid YAML document with jobs, without anchors, aliases, merge keys and repeated keys"},
		"no jobs":                        {both("a: 1\n# %s %s\n"), "the file is not a workflow that peephole reads: it must be one valid YAML document with jobs, without anchors, aliases, merge keys and repeated keys"},
		"a list":                         {both("- 1\n# %s %s\n"), "the file is not a workflow that peephole reads: it must be one valid YAML document with jobs, without anchors, aliases, merge keys and repeated keys"},
		"a job that is no mapping":       {both("jobs: {a: 1}\n# %s %s\n"), "the file is not a workflow that peephole reads: it must be one valid YAML document with jobs, without anchors, aliases, merge keys and repeated keys"},
		"a step that is no mapping":      {both(steps("- text", "# %s %s")), "      # 1.2.4 1.2.4"},
		"a line only YAML counts":        {both("a: 1\r" + steps("- uses: acme/tools@<acme/tools:v%s> # v%s")), ""},
		"inputs that are a list":         {both(steps("- uses: acme/tools@<acme/tools:v%s> # v%s", "  with:", "    - a")), "line 6: acme/tools is given inputs that are not names with values"},
		"inputs that are a text":         {both(steps("- uses: acme/tools@<acme/tools:v%s> # v%s", "  with: a")), "line 6: acme/tools is given inputs that are not names with values"},
		"inputs that are nothing":        {both(steps("- uses: acme/tools@<acme/tools:v%s> # v%s", "  with:")), "line 6: acme/tools is given inputs that are not names with values"},
		"an input whose name is a list":  {both(steps("- uses: acme/tools@<acme/tools:v%s> # v%s", "  with: {[a]: 1}")), "the file is not a workflow that peephole reads: it must be one valid YAML document with jobs, without anchors, aliases, merge keys and repeated keys"},
		"a value written over two lines": {both(steps("- uses:", "    acme/tools@<acme/tools:v%s> # v%s")), ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			decision, result := judge(t, []change.File{edited(workflowPath, test.texts[0], test.texts[1])})
			if name == "a value written over two lines" {
				if decision.CodeOutcome != policy.Merge || len(result.Updates[0].Uses[0].Inputs) != 0 {
					t.Errorf("reasons = %+v\n%s", decision.Reasons, explain(result))
				}
				return
			}
			explained := slices.ContainsFunc(result.Unexpected, func(line facts.Line) bool { return line.Text == fill(test.want) || test.want == "" })
			if decision.CodeOutcome != policy.NeedsPerson || !explained {
				t.Errorf("outcome = %s, want %q\n%s", decision.CodeOutcome, fill(test.want), explain(result))
			}
		})
	}
}

// TestActionUpdatesThatAreRefused lists updates that are recorded and refused for what they say.
func TestActionUpdatesThatAreRefused(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		line string
		code policy.Code
	}{
		"older version":             {uses("v1.2.2"), policy.UnknownKind},
		"another flavour":           {uses("v1.2.4-node"), policy.UnknownKind},
		"same version, new commit":  {"- uses: acme/tools@0123456789012345678901234567890123456789 # v1.2.3", policy.TagMoved},
		"commit of another version": {"- uses: acme/tools@<acme/tools:v1.2.5> # v1.2.4", policy.ContentMismatch},
		"new major version":         {uses("v2.0.0"), policy.NotAllowed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			decision, result := judge(t, []change.File{edited(workflowPath, steps(uses("v1.2.3")), steps(test.line))})
			refused := slices.ContainsFunc(decision.Reasons, func(reason policy.Reason) bool { return reason.Code == test.code })
			if !refused || decision.CodeOutcome != policy.NeedsPerson || len(result.Updates) != 1 {
				t.Errorf("reasons = %+v\n%s", decision.Reasons, explain(result))
			}
		})
	}
}

func TestWorkflowsAreReadOnlyWhenAsked(t *testing.T) {
	t.Parallel()

	file := edited(workflowPath, steps(uses("v1.2.3")), steps(uses("v1.2.4")))
	link := file
	link.Regular, file.Workflow = false, false
	added := link
	added.Regular, added.Status = true, "added"
	for name, changed := range map[string]change.File{"no rule names actions": file, "a link": link, "a new file": added} {
		decision, result := judge(t, []change.File{changed})
		unread := slices.ContainsFunc(decision.Reasons, func(reason policy.Reason) bool { return reason.Code == policy.WorkflowChange })
		if !unread || len(result.Updates) != 0 || len(result.Workflows) != 0 {
			t.Errorf("%s: reasons = %+v\n%s", name, decision.Reasons, explain(result))
		}
	}
}

func TestIsWorkflow(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]bool{
		".github/workflows/ci.yml": true, ".github/workflows/ci.yaml": true, ".github/workflows/nested/ci.yml": false, ".github/workflows/actions.lock": false,
		"docs/.github/workflows/ci.yml": false, ".github/actions/a/action.yml": false, "action.yml": false, ".GitHub/workflows/ci.yml": false,
	} {
		if got := change.IsWorkflow(path); got != want {
			t.Errorf("%s: %t", path, got)
		}
	}
}

func TestLastLineThatOnlyYAMLCounts(t *testing.T) {
	t.Parallel()

	before := "a: 1\r" + strings.TrimSuffix(steps(uses("v1.2.3")), "\n")
	if decision, result := judge(t, []change.File{edited(workflowPath, before, replace(before, "1.2.3", "1.2.4"))}); decision.CodeOutcome != policy.NeedsPerson || len(result.Updates) != 0 {
		t.Errorf("outcome = %s\n%s", decision.CodeOutcome, explain(result))
	}
}

// TestNothingInAWorkflowMayBeShared has an ordinary update next to something
// that other files may have.
func TestNothingInAWorkflowMayBeShared(t *testing.T) {
	t.Parallel()

	before, after := steps(uses("v1.2.3")), steps(uses("v1.2.4"))
	for name, start := range map[string]string{
		"anchor":                       "x: &a 1\n",
		"anchor on a key":              "&a x: 1\n",
		"alias":                        "x: &a 1\ny: *a\n",
		"merge key without an alias":   "x: {<<: {a: 1}}\n",
		"merge key by its tag":         "x: {!!merge m: {a: 1}}\n",
		"merge key deep in a sequence": "x: [1, [{<<: {a: 1}}]]\n",
	} {
		for side, texts := range map[string][2]string{"both": {start + before, start + after}, "before": {start + before, after}, "after": {before, start + after}} {
			decision, result := judge(t, []change.File{edited(workflowPath, texts[0], texts[1])})
			if decision.CodeOutcome != policy.NeedsPerson || len(result.Updates) != 0 || len(result.Unexpected) == 0 {
				t.Errorf("%s, %s: outcome = %s\n%s", name, side, decision.CodeOutcome, explain(result))
			}
		}
	}
}
