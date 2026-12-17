package change_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
)

func TestALineThatOnlyNamesAnActionSaysNothingElse(t *testing.T) {
	t.Parallel()

	const action = "acme/tools@0123456789012345678901234567890123456789"
	for line, want := range map[string]bool{
		"- uses: " + action + " # v1.2.4": true, "  uses: " + action: true, "- {name: tools, uses: " + action + "}": true,
		"- uses: " + action + " # keeps its cache in Postgres": false, "- {uses: " + action + ", with: {store: postgres}}": false, "with: {store: postgres}": false,
	} {
		if got := change.OnlyPins(line); got != want {
			t.Errorf("%q: only pins = %t, want %t", line, got, want)
		}
	}
}

func TestWhatEveryStepHasSaysNothing(t *testing.T) {
	t.Parallel()

	for line, want := range map[string]bool{
		"- name: Setup": true, "  id: tools": true, "- {name: Setup, id: postgres}": true, "with:": true, "env:": true, "uses:": true, "- name: Setup # v1.2.4": true,
		"- uses: acme/tools@0123456789012345678901234567890123456789 # v1.2.4": true, "": true,
		"- name: Setup # with Postgres": false, "store: postgres": false, "with: {store: postgres}": false, "- {name: Setup, run: make}": false, "runs-on: ubuntu-latest": false, "name: [a]": false, "- make": false, "a: [": false,
	} {
		if got := change.SaysNothing(".github/workflows/ci.yml", line); got != want {
			t.Errorf("%q: says nothing = %t, want %t", line, got, want)
		}
	}
	for line, want := range map[string]bool{"- name: postgres": false, "env:": false, "image: web:1.2.4": true} {
		if got := change.SaysNothing("deploy/web.yaml", line); got != want {
			t.Errorf("%q in a workload: says nothing = %t, want %t", line, got, want)
		}
	}
}
