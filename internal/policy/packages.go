package policy

import (
	"cmp"
	"regexp"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const defaultPackageTag = versionLetter + versionMark

var packageName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// PackageSource says which repository on GitHub publishes the releases of a
// package of pypi.org. The operator writes it, because it decides what a
// reviewer believes about the package. Nothing in a pull request and nothing
// that pypi.org shows about a project can add to it.
//
// An entry covers one package, in any spelling that pypi.org takes for its
// name. ReleaseTag is the tag of its releases, and is v{version} when it is
// left out. {version} stands for the version as pypi.org writes it.
type PackageSource struct {
	Package    string `yaml:"package" json:"package"`
	Repository string `yaml:"repository" json:"repository"`
	ReleaseTag string `yaml:"release_tag" json:"release_tag"`
}

// normal returns the entry as it is compared.
func (s PackageSource) normal() PackageSource {
	return PackageSource{
		Package: facts.PyPI.Canonical(s.Package), Repository: s.Repository, ReleaseTag: cmp.Or(s.ReleaseTag, defaultPackageTag),
	}
}

func (p *Policy) packageSources() []PackageSource {
	var sources []PackageSource
	for _, source := range p.PackageSources {
		sources = append(sources, source.normal())
	}
	return sources
}

// PackageSource returns the source the operator named for a package of pypi.org.
func (p *Policy) PackageSource(name string) (ReleaseSource, bool) {
	for _, source := range p.packageSources() {
		if facts.PyPI.SamePackage(source.Package, name) {
			return ReleaseSource{Image: name, Repository: source.Repository, ImageTag: versionMark, ReleaseTag: source.ReleaseTag}, true
		}
	}
	return ReleaseSource{}, false
}

func (p *Policy) packageSourceProblems(found *problemList) {
	seen := map[string]bool{}
	for index, source := range p.packageSources() {
		if written := p.PackageSources[index].Package; !packageName.MatchString(written) {
			found.add("package_sources: package %q must be the name of one package of pypi.org, without a version and without a pattern", written)
			continue
		}
		if seen[source.Package] {
			found.add("package_sources: %s is listed twice", source.Package)
		}
		seen[source.Package] = true
		found.checkPublisher("package_sources of "+source.Package, source.Repository, source.ReleaseTag)
	}
}
