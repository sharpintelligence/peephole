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
	repositoryParts  = 3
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

// ModuleOnGitHub returns the repository the go command reads a module from,
// and the tags its versions have there. Only the fixed rule for github.com is
// used: the repository is the first three elements of the path, and a module
// in a directory below has that directory in front of its tags. Nothing is
// asked or guessed for other hosts.
func ModuleOnGitHub(path string) (ReleaseSource, bool) {
	if module.CheckPath(path) != nil {
		return ReleaseSource{}, false
	}
	parts := strings.Split(unversioned(path), pathSeparator)
	if len(parts) < repositoryParts || !onGitHub(path) {
		return ReleaseSource{}, false
	}
	repository := strings.Join(parts[1:repositoryParts], pathSeparator)
	if !github.ValidRepository(repository) || strings.HasSuffix(repository, clonedSuffix) {
		return ReleaseSource{}, false
	}
	tag := strings.Join(append(parts[repositoryParts:], moduleVersionTag), pathSeparator)
	return ReleaseSource{Image: path, Repository: repository, ImageTag: moduleVersionTag, ReleaseTag: tag}, true
}

// ModuleSource returns where the release notes of a Go module are. A path on
// github.com names its repository itself, and an entry can only add the
// changelog file of exactly this module. For any other path it is the source
// the operator named, from the longest entry that covers it.
func (p *Policy) ModuleSource(path string) (ReleaseSource, bool) {
	if onGitHub(path) {
		source, known := ModuleOnGitHub(path)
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
		if seen[source.root()] {
			found.add("module_sources: %s is listed twice", source.root())
		}
		seen[source.root()] = true
		if problem := changelogProblem(source.Changelog); problem != "" {
			found.add("module_sources of %s: %s", source.Module, problem)
		}
		if onGitHub(source.Module) {
			if _, known := ModuleOnGitHub(source.Module); !known || source.Changelog == "" || source.Repository != "" || source.ReleaseTag != "" {
				found.add("module_sources: %s is on github.com, where the path names the repository and its tags, so the entry needs changelog and can have nothing else", source.Module)
			}
			continue
		}
		if !github.ValidRepository(source.Repository) || strings.HasSuffix(source.Repository, clonedSuffix) {
			found.add("module_sources of %s: repository %q is not owner/name", source.Module, source.Repository)
		}
		if source.ReleaseTag != "" && !oneExactTag(source.ReleaseTag) {
			found.add("module_sources of %s: release_tag needs {version} once and nothing that stands for more than one tag", source.Module)
		}
	}
}
