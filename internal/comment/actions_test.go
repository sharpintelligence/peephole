package comment_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/comment"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func TestRenderActions(t *testing.T) {
	t.Parallel()

	var names []string
	for number := range 13 {
		names = append(names, fmt.Sprintf("n%d", number))
	}
	tools := facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", NewDigest: "new", Action: &facts.ActionChange{
		Branch: "main", Loads: []string{"x/y@v1` @maintainer"}, Movable: []string{"x/y@v1"}, Differences: []facts.ActionDifference{
			{Kind: facts.InputsRepeatDefaults, Names: []string{"second` @maintainer"}, Total: 1},
			{Kind: facts.DefaultsNarrowed, Names: []string{"first` @maintainer"}, Total: 1},
			{Kind: facts.ActionFilesChanged, Names: names, Total: 40},
		},
	}}
	fork := facts.Update{Datasource: facts.GitHubActions, Package: "acme/fork", NewDigest: "evil", Action: &facts.ActionChange{}}
	scan := func(update facts.Update, unscanned string) facts.UpdateAdvisories {
		return facts.UpdateAdvisories{Update: update.Key(), Unscanned: unscanned, Introduced: []facts.Advisory{{ID: "GHSA-1", Severity: facts.Low, Fix: facts.FixUnknown, Package: "acme/tools"}}}
	}
	snapshot := facts.Snapshot{
		Updates:    []facts.Update{tools, fork, {Datasource: facts.Container, Package: "web"}},
		Advisories: &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{scan(tools, ""), scan(fork, "no answer")}},
	}
	text := comment.Render(policy.Decision{}, snapshot).Numbered(1)
	for _, want := range []string{
		"- `acme/tools`, commit `new` on branch `main`\n  - 1 new inputs default to what another input was handed before, or to nothing: `second' @maintainer`\n",
		"  - 1 inputs default to what they did before, or to nothing: `first' @maintainer`\n",
		"  - 40 files of its repository differ: `n0`, ", "`n11`, 28 more\n",
		"  - it runs 1 other actions or images, 1 of them not pinned to their content: `x/y@v1' @maintainer`\n", "- `acme/fork`, commit `evil` not found on a branch\n",
		"- `acme/tools`: 0 fixed, 0 unchanged, 1 new: `GHSA-1 in acme/tools (low, fix unknown)`\n", "- `acme/fork` was not looked up: `no answer`\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	if strings.Contains(text, "image scanner") {
		t.Errorf("actions are shown as images:\n%s", text)
	}
	snapshot.Updates, snapshot.Advisories.Updates = slices.Repeat([]facts.Update{tools}, 30), slices.Repeat(snapshot.Advisories.Updates[:1], 30)
	if text := comment.Render(policy.Decision{}, snapshot).Numbered(1); strings.Count(text, "- and 5 more\n") != 3 {
		t.Errorf("the lists are not limited:\n%s", text)
	}
}

func TestAnActionInsideAnotherSaysWhichOne(t *testing.T) {
	t.Parallel()

	outer := facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", OldVersion: "v1.2.3", NewVersion: "v1.2.4", NewDigest: "new", Kind: "patch", Action: &facts.ActionChange{Branch: "main"}}
	inner := facts.Update{
		Datasource: facts.GitHubActions, Package: "acme/attest", OldVersion: "v2.0.0", NewVersion: "v2.0.1", NewDigest: "inner", Kind: "patch",
		Action: &facts.ActionChange{Branch: "main"}, Inside: &facts.InnerUse{Action: "acme/tools` @maintainer", Commit: "new", Step: 2},
	}
	text := comment.Render(policy.Decision{}, facts.Snapshot{Updates: []facts.Update{outer, inner}}).Numbered(1)
	for _, want := range []string{
		"- `acme/tools` `v1.2.3` to `v1.2.4` (github-actions, patch, ", "- `acme/attest` inside `acme/tools' @maintainer` `v2.0.0` to `v2.0.1` (github-actions, patch, ",
		"- `acme/tools`, commit `new` on branch `main`\n", "- `acme/attest` inside `acme/tools' @maintainer`, commit `inner` on branch `main`\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
}
