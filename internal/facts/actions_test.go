package facts_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestNamesOfActions(t *testing.T) {
	t.Parallel()

	for name, want := range map[string][2]string{
		"acme/tools": {"acme/tools", ""}, "acme/tools/setup/go": {"acme/tools", "setup/go"}, "acme/flows/.github/workflows/a.yml": {"acme/flows", ".github/workflows/a.yml"}, "odd": {"odd", ""}, "": {"", ""},
	} {
		if repository, path := facts.ActionRepository(name), facts.ActionPath(name); repository != want[0] || path != want[1] {
			t.Errorf("%q: %q and %q", name, repository, path)
		}
	}
	if !facts.GitHubActions.SamePackage("Acme/Tools", "acme/tools") {
		t.Error("the case of an action's name matters")
	}
}

func TestDifferencesOfAnActionAreToldWithoutItsNames(t *testing.T) {
	t.Parallel()

	for kind, want := range map[facts.ActionDifferenceKind]string{
		facts.InputsAdded:          "2 inputs are new, and none has to be set",
		facts.InputsRepeatDefaults: "2 new inputs default to what another input was handed before, or to nothing",
		facts.DefaultsNarrowed:     "2 inputs default to what they did before, or to nothing",
		facts.PermissionsNamed:     "its documentation names 2 permissions that it did not name before",
		facts.ActionFilesChanged:   "2 files of its repository differ",
	} {
		if got := (facts.ActionDifference{Kind: kind, Names: []string{"${{ github.token }}"}, Total: 2}).Sentence(); got != want {
			t.Errorf("%s: %q", kind, got)
		}
	}
}

func TestAnActionInsideAnother(t *testing.T) {
	t.Parallel()

	inner := facts.Update{Datasource: facts.GitHubActions, Package: "acme/attest", Inside: &facts.InnerUse{Action: "acme/tools", Step: 2}}
	outer, module := facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools"}, facts.Update{Datasource: facts.Go, Package: "example.com/a", Indirect: true}
	if place := inner.Inside.Place(); place != "step 3 of acme/tools" {
		t.Errorf("place = %q", place)
	}
	if !inner.ChosenByOthers() || outer.ChosenByOthers() || !module.ChosenByOthers() {
		t.Error("it is not told who chooses a version")
	}
	both := outer
	both.AlsoInside = []facts.InnerUse{{Action: "acme/wrapper"}}
	if !inner.RunInside() || !both.RunInside() || outer.RunInside() || both.ChosenByOthers() {
		t.Error("it is not told which action another one runs")
	}
	named := facts.NamedByChange([]facts.Update{outer, inner, module})
	if len(named) != 2 || named[0].Package != "acme/tools" || named[1].Package != "example.com/a" || facts.NamedByChange(nil) != nil {
		t.Errorf("named = %+v", named)
	}
}
