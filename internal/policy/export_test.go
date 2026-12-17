package policy

import (
	"maps"
	"slices"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// CompiledCodes lists the code of every compiled check.
func CompiledCodes() []Code {
	codes := make([]Code, len(compiledChecks))
	for index, check := range compiledChecks {
		codes[index] = check.code
	}
	return codes
}

// Approvable lists the datasources a rule can name.
func Approvable() []facts.Datasource {
	return slices.Sorted(maps.Keys(approvable))
}

// EvidenceFor counts what has to be known about an update.
func EvidenceFor(datasource facts.Datasource) int {
	return len(approvable[datasource])
}
