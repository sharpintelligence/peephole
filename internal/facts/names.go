package facts

import (
	"regexp"
	"strings"
)

const (
	dockerHub        = "docker.io"
	officialImages   = "library"
	localRegistry    = "localhost"
	anyOneSegment    = "*"
	anySegments      = "**"
	pathSeparator    = "/"
	registryMarks    = ".:"
	crateSeparator   = "-"
	crateAlternative = "_"
)

var (
	dockerHubAliases = []string{"index.docker.io", "registry-1.docker.io", "registry.hub.docker.com", "hub.docker.com"}
	pythonSeparators = regexp.MustCompile(`[-_.]+`)
)

// Canonical returns the one spelling of a package name that all comparisons
// use: for protection, for rules and for advisories. It also accepts the
// patterns of a policy, which keep their wildcards.
func (d Datasource) Canonical(name string) string {
	switch d {
	case Container:
		return canonicalImage(name)
	case PyPI:
		return pythonSeparators.ReplaceAllString(strings.ToLower(name), "-")
	case Crates:
		return strings.ReplaceAll(strings.ToLower(name), crateAlternative, crateSeparator)
	case Go:
		return name
	case GitHub, GitHubActions, GitHubReleases, Helm, NPM, Unrecognised:
		return strings.ToLower(name)
	default:
		return strings.ToLower(name)
	}
}

// SamePackage reports whether two names mean the same package.
func (d Datasource) SamePackage(first, second string) bool {
	return d.Canonical(first) == d.Canonical(second)
}

func canonicalImage(name string) string {
	name = strings.ToLower(name)
	registry, rest, hasPath := strings.Cut(name, pathSeparator)
	if registry == anySegments || registry == anyOneSegment && hasPath {
		return name
	}
	if !hasPath || !strings.ContainsAny(registry, registryMarks) && registry != localRegistry {
		registry, rest = dockerHub, name
	}
	for _, alias := range dockerHubAliases {
		if registry == alias {
			registry = dockerHub
		}
	}
	if registry == dockerHub && !strings.Contains(rest, pathSeparator) && rest != anySegments {
		rest = officialImages + pathSeparator + rest
	}
	return registry + pathSeparator + rest
}
