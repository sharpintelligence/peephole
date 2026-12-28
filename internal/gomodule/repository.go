package gomodule

import (
	"strings"

	"golang.org/x/mod/module"

	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	gitHubHost      = "github.com"
	repositoryParts = 3
	clonedSuffix    = ".git"
)

// GitHubRepository returns the repository on github.com that the go command
// reads a module from, as owner/name, and the directory of the module in it,
// which is empty at the top. Only the fixed rule for github.com is used: the
// repository is the first three elements of the path. Nothing is asked or
// guessed for other hosts.
func GitHubRepository(path string) (repository, directory string, known bool) {
	if module.CheckPath(path) != nil {
		return "", "", false
	}
	unversioned, _, _ := module.SplitPathVersion(path)
	parts := strings.Split(unversioned, "/")
	if len(parts) < repositoryParts || parts[0] != gitHubHost {
		return "", "", false
	}
	repository = parts[1] + "/" + parts[2]
	if !github.ValidRepository(repository) || strings.HasSuffix(repository, clonedSuffix) {
		return "", "", false
	}
	return repository, strings.Join(parts[repositoryParts:], "/"), true
}
