package material

import (
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// LookedAt returns how many characters and lines a search for the names of an
// update looks at.
func LookedAt(text string, update facts.Update) int {
	wanted := needlesFor([]facts.Update{update})
	lowered := strings.ToLower(text)
	lines := strings.Split(lowered, "\n")
	if wanted.anywhereIn(lowered) {
		wanted.paragraphsWith(lines, wanted.namedIn(lines))
	}
	return *wanted.looked
}

// ModuleSource returns where the releases of a Go module are published.
var ModuleSource = moduleSource
