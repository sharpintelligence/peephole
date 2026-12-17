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
