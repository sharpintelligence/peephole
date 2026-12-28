package material

import (
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/uvlock"
)

const (
	packageUnlisted    = "package_sources names no repository for the package, so no repository is known that publishes its releases"
	packageOtherGitHub = "release notes of a package are read only from github.com itself, and peephole is set up for another GitHub"
	packageMoved       = "the repository of the package has another name today"
	packagePrivate     = "the repository of the package is not public"
	packageNotPlain    = "the version of the package is not plain numbers such as 1.2.3, so no release notes can be found for it"
)

// isComparedLock reports whether a file is the uv.lock of an update of a
// package. Code compared all of it with its old text, and nearly every line has
// a version or a hash, so showing each such line of a changed file would show
// all of it. It is searched like a file that did not change, and the diff still
// has what changed in it.
func isComparedLock(name string, updates []facts.Update) bool {
	return uvlock.Reads(name) && slices.ContainsFunc(updates, func(update facts.Update) bool {
		return update.Datasource == facts.PyPI && slices.Contains(update.Files, name)
	})
}

// spellingsOf returns how a repository can write the last part of a name, in
// lower case. Code imports most packages of pypi.org under their name with
// underscores, and pypi.org also takes dots for the hyphens.
func spellingsOf(datasource facts.Datasource, name string) []string {
	if datasource != facts.PyPI {
		return []string{strings.ToLower(name)}
	}
	name = datasource.Canonical(name)
	spellings := []string{name, strings.ReplaceAll(name, "-", "_"), strings.ReplaceAll(name, "-", ".")}
	return slices.Compact(spellings)
}
