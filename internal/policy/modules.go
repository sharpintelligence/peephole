package policy

import (
	"cmp"
	"slices"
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
//
// Changelog is a file of the repository, as in a ReleaseSource. It counts for
// Module alone, also when the entry covers modules below it, because those have
// other versions. For a module on github.com an entry has nothing else to say.
type ModuleSource struct {
	Module     string `yaml:"module" json:"module"`
	Repository string `yaml:"repository" json:"repository"`
	ReleaseTag string `yaml:"release_tag" json:"release_tag"`
	Changelog  string `yaml:"changelog" json:"changelog,omitempty"`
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

// moduleOnGitHub returns the repository that the path of a module names on
// github.com, and the tags its versions have there: a module in a directory of
// the repository has that directory in front of its tags.
func moduleOnGitHub(path string) (ReleaseSource, bool) {
	repository, directory, known := gomodule.GitHubRepository(path)
	if !known {
		return ReleaseSource{}, false
	}
	tag := moduleVersionTag
	if directory != "" {
		tag = directory + pathSeparator + moduleVersionTag
	}
	return ReleaseSource{Image: path, Repository: repository, ImageTag: moduleVersionTag, ReleaseTag: tag}, true
}

// ModuleSource returns where the release notes of a Go module are. A path on
// github.com names its repository itself, and an entry can only add the
// changelog file of exactly this module. For any other path it is the source
// the operator named, from the longest entry that covers it.
func (p *Policy) ModuleSource(path string) (ReleaseSource, bool) {
	if onGitHub(path) {
		source, known := moduleOnGitHub(path)
		if index := slices.IndexFunc(p.ModuleSources, func(entry ModuleSource) bool { return entry.root() == unversioned(path) }); known && index >= 0 {
			source.Changelog = p.ModuleSources[index].Changelog
		}
		return source, known
	}
	if module.CheckPath(path) != nil {
		return ReleaseSource{}, false
	}
	var found ReleaseSource
	longest := 0
	for _, entry := range p.ModuleSources {
		tag, covered := entry.releaseTagOf(path)
		if length := len(entry.root()); covered && length > longest {
			longest = length
			found = ReleaseSource{Image: path, Repository: entry.Repository, ImageTag: moduleVersionTag, ReleaseTag: tag}
			if entry.root() == unversioned(path) {
				found.Changelog = entry.Changelog
			}
		}
	}
	return found, longest > 0
}

func (p *Policy) moduleSourceProblems(found *problemList) {
	seen := map[string]bool{}
	for _, source := range p.ModuleSources {
		if module.CheckPath(source.Module) != nil {
			found.add("module_sources: module %q must be the full path of a module, such as go.yaml.in/yaml, without a pattern", source.Module)
			continue
		}
		if seen[source.root()] {
			found.add("module_sources: %s is listed twice", source.root())
		}
		seen[source.root()] = true
		if problem := changelogProblem(source.Changelog); problem != "" {
			found.add("module_sources of %s: %s", source.Module, problem)
		}
		if onGitHub(source.Module) {
			if _, known := moduleOnGitHub(source.Module); !known || source.Changelog == "" || source.Repository != "" || source.ReleaseTag != "" {
				found.add("module_sources: %s is on github.com, where the path names the repository and its tags, so the entry needs changelog and can have nothing else", source.Module)
			}
			continue
		}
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
