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
