package material

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	projectFile    = "pyproject.toml"
	settingsSuffix = ".toml"
)

// tableHeader takes only names without quotes for the first key, because an
// element of a nested array can stand on a line of its own as well.
var (
	tableHeader = regexp.MustCompile(`^\s*\[\[?\s*([A-Za-z0-9_-]+)\s*(?:\.\s*["']?([A-Za-z0-9_.-]+?)["']?\s*(?:\..*)?)?\]\]?\s*(?:#.*)?$`)
	toolTable   = "tool"
)

// packageSettingsIn returns the indexes of the lines that set up an updated
// Python package: its tables below tool in a pyproject.toml, and all of a TOML
// file with its name. The lines are for reading: nothing is concluded from them.
func packageSettingsIn(name string, content []byte, updates []facts.Update) []int {
	var packages []string
	for _, update := range updates {
		if update.Datasource == facts.PyPI {
			packages = append(packages, facts.PyPI.Canonical(update.Package))
		}
	}
	base := path.Base(name)
	own, isTOML := strings.CutSuffix(strings.TrimPrefix(base, "."), settingsSuffix)
	whole := isTOML && slices.Contains(packages, facts.PyPI.Canonical(own))
	if len(packages) == 0 || !whole && base != projectFile {
		return nil
	}
	var found []int
	inside := whole
	for index, line := range strings.Split(string(content), "\n") {
		if header := tableHeader.FindStringSubmatch(line); header != nil && !whole {
			table, _, _ := strings.Cut(header[2], ".")
			inside = header[1] == toolTable && slices.Contains(packages, facts.PyPI.Canonical(table))
		}
		if inside {
			found = append(found, index)
		}
	}
	return found
}
