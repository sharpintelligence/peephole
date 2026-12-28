package material

import (
	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const (
	moduleVersionTag = "v{version}"

	moduleElsewhere   = "the module is not on github.com and module_sources names no repository for it, so no repository is known that publishes its releases"
	moduleOtherGitHub = "release notes of a module are read only from github.com itself, and peephole is set up for another GitHub"
	moduleMoved       = "the repository of the module has another name today"
	modulePrivate     = "the repository of the module is not public"
	moduleNotReleased = "the version of the module is not a plain release such as v1.2.3, so no release notes can be found for it"
)

// moduleSource returns the repository the go command reads a module from, and
// the tags its versions have there: a module in a directory of the repository
// has that directory in front of its tags.
func moduleSource(path string) (policy.ReleaseSource, bool) {
	repository, directory, known := gomodule.GitHubRepository(path)
	if !known {
		return policy.ReleaseSource{}, false
	}
	source := policy.ReleaseSource{Image: path, Repository: repository, ImageTag: moduleVersionTag, ReleaseTag: moduleVersionTag}
	if directory != "" {
		source.ReleaseTag = directory + "/" + moduleVersionTag
	}
	return source, true
}
