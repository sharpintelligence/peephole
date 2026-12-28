package material

import (
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// InsertedRun and NamesVersion are how a changelog file is compared.
var (
	InsertedRun  = insertedRun
	NamesVersion = namesVersion
)

// LookedAt returns how many characters and lines of a document a search for the
// names of an update looks at.
func LookedAt(text string, update facts.Update) int {
	wanted := needlesFor([]facts.Update{update})
	lowered := strings.ToLower(text)
	lines := strings.Split(lowered, "\n")
	if wanted.anywhereIn(lowered) {
		wanted.paragraphsWith(lines, wanted.namedIn(lines), wanted.headingsOf("a.md", lines))
	}
	return *wanted.looked
}
