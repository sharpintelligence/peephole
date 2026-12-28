package policy

import (
	"cmp"
	"strings"

	"golang.org/x/mod/module"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/gomodule"
)

const (
	moduleVersionTag = versionLetter + versionMark
	clonedSuffix     = ".git"
	pathSeparator    = "/"
)

// ModuleSource says which repository on GitHub publishes the releases of a Go
// module whose path does not say so itself. The operator writes it, because it
// decides what a reviewer believes about the module. Nothing in a pull request,
// no proxy and no host of a module can add to it. The major version at the end
// of a path does not matter.
//
// Without ReleaseTag, Module is the path of the root of the repository. The
// entry covers that module and every module below it, under the tags the go
// command reads: v{version}, with the directory of the module in front. With
// ReleaseTag it covers Module alone, whose releases have exactly these tags.
type ModuleSource struct {
	Module     string `yaml:"module" json:"module"`
	Repository string `yaml:"repository" json:"repository"`
	ReleaseTag string `yaml:"release_tag" json:"release_tag"`
}

func (s ModuleSource) root() string {
	return unversioned(s.Module)
}

// releaseTagOf returns the tags of the releases of a module, or false when the
// entry does not cover it. No module is below another one on gopkg.in, where
// the major version is part of the last element and not an element of its own.
func (s ModuleSource) releaseTagOf(path string) (string, bool) {
	name := unversioned(path)
	if name == s.root() {
		return cmp.Or(s.ReleaseTag, moduleVersionTag), true
	}
	_, major, _ := module.SplitPathVersion(path)
	directory, below := strings.CutPrefix(name, s.root()+pathSeparator)
	if !below || s.ReleaseTag != "" || strings.HasPrefix(major, dot) {
		return "", false
	}
	return directory + pathSeparator + moduleVersionTag, true
}

func unversioned(path string) string {
	name, _, _ := module.SplitPathVersion(path)
	return name
}

func onGitHub(path string) bool {
	host, _, _ := strings.Cut(path, pathSeparator)
	return host == gitHubHost
}

// ModuleSource returns the source the operator named for a Go module, from the
// longest entry that covers it. A path on github.com names its repository
// itself and never has one.
func (p *Policy) ModuleSource(path string) (ReleaseSource, bool) {
	if module.CheckPath(path) != nil || onGitHub(path) {
		return ReleaseSource{}, false
	}
	var found ReleaseSource
	longest := 0
	for _, entry := range p.ModuleSources {
		tag, covered := entry.releaseTagOf(path)
		if length := len(entry.root()); covered && length > longest {
			longest = length
			found = ReleaseSource{Image: path, Repository: entry.Repository, ImageTag: moduleVersionTag, ReleaseTag: tag}
		}
	}
	return found, longest > 0
}

// ModuleRepository returns the repository on GitHub, as owner/name, whose
// releases are believed to be those of a Go module: the one that its path names
// on github.com, and elsewhere the one that the operator named.
func (p *Policy) ModuleRepository(path string) (string, bool) {
	if repository, _, known := gomodule.GitHubRepository(path); known {
		return repository, true
	}
	source, known := p.ModuleSource(path)
	return source.Repository, known
}

func (p *Policy) moduleSourceProblems(found *problemList) {
	seen := map[string]bool{}
	for _, source := range p.ModuleSources {
		if module.CheckPath(source.Module) != nil {
			found.add("module_sources: module %q must be the full path of a module, such as go.yaml.in/yaml, without a pattern", source.Module)
			continue
		}
		if onGitHub(source.Module) {
			found.add("module_sources: %s is on github.com, where the path names the repository", source.Module)
		}
		if seen[source.root()] {
			found.add("module_sources: %s is listed twice", source.root())
		}
		seen[source.root()] = true
		found.checkPublisher("module_sources of "+source.Module, source.Repository, cmp.Or(source.ReleaseTag, moduleVersionTag))
	}
}

// checkPublisher checks the repository and the release tag of an entry that
// names where something other than an image is released.
func (l *problemList) checkPublisher(entry, repository, releaseTag string) {
	if !github.ValidRepository(repository) || strings.HasSuffix(repository, clonedSuffix) {
		l.add("%s: repository %q is not owner/name", entry, repository)
	}
	if !oneExactTag(releaseTag) {
		l.add("%s: release_tag needs {version} once and nothing that stands for more than one tag", entry)
	}
}
