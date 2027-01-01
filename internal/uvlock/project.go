package uvlock

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	projectFile    = "pyproject.toml"
	projectRule    = "only the lowest or the exact version of a package in a list of requirements may differ"
	tableRule      = "a requirement may differ only in [project], [project.optional-dependencies] or [dependency-groups]"
	lockRule       = "pyproject.toml and uv.lock do not change the same requirements"
	maxProjectSize = 1 << 20
)

const bound = `(>=|==)([0-9][0-9.]*)`

var (
	projectLine   = regexp.MustCompile(`^(\s*")([A-Za-z0-9][A-Za-z0-9._-]*)((?:\[[A-Za-z0-9._, -]*\])?)` + bound + `((?:\s*;[^"\\]*)?",?)$`)
	metadataLine  = regexp.MustCompile(`^(    \{ |[a-z0-9-]+ = \[\{ )name = "([a-z0-9-]+)"(, (?:[^"]|"[^"]*")*?)specifier = "` + bound + `"( \},| \}\])$`)
	projectSource = regexp.MustCompile(`^source = \{ (?:virtual|editable) = "\." \}$`)
	tableStart    = regexp.MustCompile(`^\s*\[`)
	nameSpellings = regexp.MustCompile(`[-_.]+`)
)

// lockedTables are the tables of pyproject.toml whose requirements uv.lock
// repeats and installs. What a build or a tool requires is not among them.
var lockedTables = []string{"[project]", "[project.optional-dependencies]", "[dependency-groups]"}

// Project is the two versions of the pyproject.toml beside a lock file.
type Project struct {
	Before []byte
	After  []byte
}

// ProjectOf returns the path of the pyproject.toml that a lock file belongs to.
func ProjectOf(lockPath string) string {
	return path.Join(path.Dir(lockPath), projectFile)
}

// raise is a requirement whose version was raised, and nothing else of it.
type raise struct {
	name     string
	operator string
	from     string
	to       string
}

// raiseIn compares a line before and after. Both have to be the same
// requirement, and only the version in it may differ.
func raiseIn(pattern *regexp.Regexp, before, after string) (raise, bool) {
	was, is := pattern.FindStringSubmatch(before), pattern.FindStringSubmatch(after)
	if was == nil || is == nil {
		return raise{}, false
	}
	const from = 5
	found := raise{name: strings.ToLower(nameSpellings.ReplaceAllString(is[2], nameSeparator)), operator: is[4], from: was[from], to: is[from]}
	was[0], is[0], was[from], is[from] = "", "", "", ""
	return found, slices.Equal(was, is)
}

// raises lists the requirements that a change of pyproject.toml raises. Lines
// are compared one by one, and it is no TOML reader: a line that differs in
// anything but one version is a problem, and so is one below any other line
// that starts like a table than those of lockedTables.
func (p Project) raises() ([]raise, error) {
	if len(p.Before) > maxProjectSize || len(p.After) > maxProjectSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", projectFile, maxProjectSize)
	}
	was, is := strings.Split(string(p.Before), "\n"), strings.Split(string(p.After), "\n")
	if len(was) != len(is) {
		return nil, fmt.Errorf("%s has %d lines and had %d: %s", projectFile, len(is), len(was), projectRule)
	}
	var found []raise
	locked := false
	for index := range was {
		if was[index] == is[index] {
			if tableStart.MatchString(is[index]) {
				locked = slices.Contains(lockedTables, strings.TrimSpace(is[index]))
			}
			continue
		}
		raised, same := raiseIn(projectLine, was[index], is[index])
		if !same {
			return nil, fmt.Errorf("%s, line %d: %s, and this line was %q", projectFile, index+1, projectRule, was[index])
		}
		if !locked {
			return nil, fmt.Errorf("%s, line %d: %s", projectFile, index+1, tableRule)
		}
		found = append(found, raised)
	}
	return found, nil
}

// raisesHere reports whether a line that differs is a raised requirement in
// what the lock file says about the project itself, and keeps it. Lines above
// the packages, such as overrides, never are.
func (c *comparison) raisesHere(before, after string, line int) bool {
	own := slices.ContainsFunc(c.next.blocks, func(b block) bool {
		return line >= b.start && line < b.end && projectSource.MatchString(c.next.lines[b.source])
	})
	raised, same := raiseIn(metadataLine, before, after)
	if !own || !same || len(c.wanted) == 0 {
		return false
	}
	c.raised = append(c.raised, raised)
	return true
}

// compareRaises checks that both files raise the same requirements, each to
// the very version that the lock file moves the package to. So the project
// asks for nothing that the lock file does not already install.
func (c *comparison) compareRaises(moved []Package) {
	order := func(a, b raise) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) }
	slices.SortFunc(c.wanted, order)
	slices.SortFunc(c.raised, order)
	if !slices.Equal(c.wanted, c.raised) {
		c.refuse("%s: %d in the one and %d in the other", lockRule, len(c.wanted), len(c.raised))
		return
	}
	for _, raised := range c.wanted {
		index := slices.IndexFunc(moved, func(p Package) bool { return p.Name == raised.name })
		switch {
		case index < 0 || moved[index].NewVersion != raised.to:
			c.refuse("%s asks for %s %s%s, which is not the version that uv.lock moves it to", projectFile, raised.name, raised.operator, raised.to)
		case !PlainVersion(raised.from) || !higher(raised.from, raised.to):
			c.refuse("%s: %s is not known to be higher than %s (package %s)", projectFile, raised.to, raised.from, raised.name)
		default:
			moved[index].Raised = true
		}
	}
}

func higher(from, to string) bool {
	return slices.Contains([]version.Kind{version.Patch, version.Minor, version.Major}, version.Classify(from, to))
}
