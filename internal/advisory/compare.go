// Package advisory works out which published vulnerabilities an update fixes,
// introduces and leaves unchanged.
package advisory

import (
	"cmp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const cvePrefix = "CVE-"

// Finding is one vulnerability that a database reports for one package.
type Finding struct {
	ID       string         `json:"id"`
	Aliases  []string       `json:"aliases,omitempty"`
	Severity facts.Severity `json:"severity"`
	Package  string         `json:"package"`
	URL      string         `json:"url,omitempty"`
}

// Comparison is the difference between two sets of findings.
type Comparison struct {
	Fixed      []facts.Advisory
	Introduced []facts.Advisory
	Unchanged  []facts.Advisory
}

type problem struct {
	vulnerability string
	packageName   string
}

type occurrences map[problem][]Finding

// Compare matches findings by vulnerability and package, whatever name each
// database uses for the vulnerability. A vulnerability counts as fixed only
// if no package has it afterwards.
func Compare(before, after []Finding) Comparison {
	names := newNames(before, after)
	old, current := names.group(before), names.group(after)
	remaining := map[string]bool{}
	for found := range current {
		remaining[found.vulnerability] = true
	}
	var result Comparison
	for found, findings := range old {
		switch {
		case len(current[found]) > 0:
			result.Unchanged = append(result.Unchanged, describe(found, slices.Concat(findings, current[found]), highest))
		case remaining[found.vulnerability]:
			result.Unchanged = append(result.Unchanged, describe(found, findings, highest))
		default:
			result.Fixed = append(result.Fixed, describe(found, findings, lowestRated))
		}
	}
	for found, findings := range current {
		if len(old[found]) == 0 {
			result.Introduced = append(result.Introduced, describe(found, findings, highest))
		}
	}
	for _, list := range [][]facts.Advisory{result.Fixed, result.Introduced, result.Unchanged} {
		slices.SortFunc(list, bySeverity)
	}
	return result
}

func bySeverity(first, second facts.Advisory) int {
	return cmp.Or(
		cmp.Compare(second.Severity.Rank(), first.Severity.Rank()),
		cmp.Compare(first.ID, second.ID),
		cmp.Compare(first.Package, second.Package),
	)
}

func highest(severities []facts.Severity) facts.Severity {
	rated := onlyRated(severities)
	if len(rated) == 0 {
		return facts.Unrated
	}
	return slices.MaxFunc(rated, byRank)
}

func lowestRated(severities []facts.Severity) facts.Severity {
	rated := onlyRated(severities)
	if len(rated) == 0 {
		return facts.Unrated
	}
	return slices.MinFunc(rated, byRank)
}

func onlyRated(severities []facts.Severity) []facts.Severity {
	return slices.DeleteFunc(slices.Clone(severities), func(severity facts.Severity) bool { return !severity.Rated() })
}

func byRank(first, second facts.Severity) int {
	return cmp.Compare(first.Rank(), second.Rank())
}

func describe(found problem, findings []Finding, choose func([]facts.Severity) facts.Severity) facts.Advisory {
	findings = slices.Clone(findings)
	slices.SortStableFunc(findings, func(first, second Finding) int { return cmp.Compare(first.ID, second.ID) })
	advisory := facts.Advisory{ID: found.vulnerability, Package: found.packageName}
	var severities []facts.Severity
	for _, finding := range findings {
		severities = append(severities, finding.Severity)
		advisory.URL = cmp.Or(advisory.URL, finding.URL)
		for _, name := range finding.names() {
			if name != advisory.ID && !isCVE(name) {
				advisory.Aliases = append(advisory.Aliases, name)
			}
		}
	}
	slices.Sort(advisory.Aliases)
	advisory.Aliases = slices.Compact(advisory.Aliases)
	advisory.Severity = choose(severities)
	return advisory
}

func (f Finding) names() []string {
	names := []string{normalize(f.ID)}
	for _, alias := range f.Aliases {
		names = append(names, normalize(alias))
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func normalize(name string) string {
	upper := strings.ToUpper(name)
	if rest, isGitHub := strings.CutPrefix(upper, "GHSA-"); isGitHub {
		return "GHSA-" + strings.ToLower(rest)
	}
	return upper
}

func isCVE(name string) bool {
	return strings.HasPrefix(name, cvePrefix)
}

type nameIndex struct {
	linked map[string][]string
}

func newNames(sets ...[]Finding) nameIndex {
	index := nameIndex{linked: map[string][]string{}}
	for _, finding := range slices.Concat(sets...) {
		index.link(finding.names())
	}
	return index
}

func (n nameIndex) link(names []string) {
	cves := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !isCVE(name) })
	for _, name := range names {
		if isCVE(name) {
			continue
		}
		if len(cves) > 1 {
			n.linked[name] = append(n.linked[name], cves...)
			continue
		}
		n.linked[name] = append(n.linked[name], names...)
	}
}

// vulnerabilities returns what a finding is about: each CVE it names, or else
// the CVEs that other findings give for the same name, or else its own name.
func (n nameIndex) vulnerabilities(finding Finding) []string {
	names := finding.names()
	if direct := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !isCVE(name) }); len(direct) > 0 {
		return direct
	}
	seen := map[string]bool{}
	var cves []string
	pending := names
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		if seen[name] {
			continue
		}
		seen[name] = true
		if isCVE(name) {
			cves = append(cves, name)
			continue
		}
		pending = append(pending, n.linked[name]...)
	}
	if len(cves) > 0 {
		return cves
	}
	smallest := names[0]
	for name := range seen {
		smallest = min(smallest, name)
	}
	return []string{smallest}
}

func (n nameIndex) group(findings []Finding) occurrences {
	grouped := occurrences{}
	for _, finding := range findings {
		for _, vulnerability := range n.vulnerabilities(finding) {
			found := problem{vulnerability: vulnerability, packageName: finding.Package}
			grouped[found] = append(grouped[found], finding)
		}
	}
	return grouped
}
