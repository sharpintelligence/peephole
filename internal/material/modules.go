package material

import (
	"strings"

	"golang.org/x/mod/module"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const (
	gitHubHost       = "github.com"
	repositoryParts  = 3
	clonedSuffix     = ".git"
	moduleVersionTag = "v{version}"

	moduleElsewhere   = "the module is not on github.com and module_sources names no repository for it, so no repository is known that publishes its releases"
	moduleOtherGitHub = "release notes of a module are read only from github.com itself, and peephole is set up for another GitHub"
	moduleMoved       = "the repository of the module has another name today"
	modulePrivate     = "the repository of the module is not public"
	moduleNotReleased = "the version of the module is not a plain release such as v1.2.3, so no release notes can be found for it"
)

// moduleSource returns the repository the go command reads a module from, and
// the tags its versions have there. Only the fixed rule for github.com is
// used: the repository is the first three elements of the path, and a module
// in a directory below has that directory in front of its tags. Nothing is
// asked or guessed for other hosts: only the policy names the repository of a
// module there.
func moduleSource(path string) (policy.ReleaseSource, bool) {
	if module.CheckPath(path) != nil {
		return policy.ReleaseSource{}, false
	}
	unversioned, _, _ := module.SplitPathVersion(path)
	parts := strings.Split(unversioned, "/")
	if len(parts) < repositoryParts || parts[0] != gitHubHost {
		return policy.ReleaseSource{}, false
	}
	repository := parts[1] + "/" + parts[2]
	if !github.ValidRepository(repository) || strings.HasSuffix(repository, clonedSuffix) {
		return policy.ReleaseSource{}, false
	}
	source := policy.ReleaseSource{Image: path, Repository: repository, ImageTag: moduleVersionTag, ReleaseTag: moduleVersionTag}
	if directory := strings.Join(parts[repositoryParts:], "/"); directory != "" {
		source.ReleaseTag = directory + "/" + moduleVersionTag
	}
	return source, true
}
