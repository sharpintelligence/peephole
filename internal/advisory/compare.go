// Package advisory works out which vulnerabilities a scanner no longer
// reports, newly reports and still reports after an update, and whether the
// scanner could judge the new version at all.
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

// Package is one entry of the package list of an image. Origin is the source
// package it was built from, if its distribution says so.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Origin  string `json:"origin,omitempty"`
}

// Contents is what a scanner found in one image. With SystemUnsupported the
// database lacks vulnerabilities of its distribution.
type Contents struct {
	Packages          []Package `json:"packages"`
	Findings          []Finding `json:"findings"`
	SystemUnsupported bool      `json:"system_unsupported,omitempty"`
}

// Programs says what the old image can start and the new one cannot.
// MissingAtStart is the program the new image's own entrypoint or command needs.
type Programs struct {
	Gone           []string `json:"gone"`
	MissingAtStart string   `json:"missing_at_start,omitempty"`
}

// Image is the old and the new image for one platform. Programs is nil if the files could not be compared.
type Image struct {
	Platform string    `json:"platform"`
	Old      Contents  `json:"old"`
	New      Contents  `json:"new"`
	Programs *Programs `json:"programs"`
}

// Comparison is the difference between two sets of images. Lost is what
// disappeared, as a fact. Unreadable says what could be judged in the old
// images only. NotJudged says what nobody knows.
type Comparison struct {
	Fixed      []facts.Advisory
	Introduced []facts.Advisory
	Unchanged  []facts.Advisory
	Lost       []string
	Unreadable []string
	NotJudged  []string
}

type problem struct {
	vulnerability string
	packageName   string
}

type occurrences map[problem][]Finding

type state int

const (
	fixed state = iota
	unchanged
	introduced
)

type outcome struct {
	state    state
	findings []Finding
}

// Compare matches findings by vulnerability and package on each platform,
// whatever name each database uses for the vulnerability. A vulnerability
// counts as fixed only if no package has it afterwards on any platform, and as
// introduced if it is new on one.
func Compare(images []Image) Comparison {
	var all []Finding
	for _, image := range images {
		all = append(all, slices.Concat(image.Old.Findings, image.New.Findings)...)
	}
	names := newNames(all)
	remaining := map[string]bool{}
	for _, image := range images {
		for found := range names.group(image.New.Findings) {
			remaining[found.vulnerability] = true
		}
	}
	outcomes := map[problem]outcome{}
	for _, image := range images {
		old, current := names.group(image.Old.Findings), names.group(image.New.Findings)
		for found, findings := range old {
			reached := fixed
			if remaining[found.vulnerability] {
				reached = unchanged
			}
			outcomes[found] = outcomes[found].add(reached, slices.Concat(findings, current[found]))
		}
		for found, findings := range current {
			if len(old[found]) == 0 {
				outcomes[found] = outcomes[found].add(introduced, findings)
			}
		}
	}
	var result Comparison
	for found, reached := range outcomes {
		switch reached.state {
		case introduced:
			result.Introduced = append(result.Introduced, describe(found, reached.findings, highest))
		case unchanged:
			result.Unchanged = append(result.Unchanged, describe(found, reached.findings, highest))
		case fixed:
			result.Fixed = append(result.Fixed, describe(found, reached.findings, lowestRated))
		}
	}
	for _, list := range [][]facts.Advisory{result.Fixed, result.Introduced, result.Unchanged} {
		slices.SortFunc(list, bySeverity)
	}
	result.Lost, result.Unreadable, result.NotJudged = comparePackages(images)
	return result
}

func (o outcome) add(reached state, findings []Finding) outcome {
	return outcome{state: max(o.state, reached), findings: slices.Concat(o.findings, findings)}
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

func newNames(findings []Finding) nameIndex {
	index := nameIndex{linked: map[string][]string{}}
	for _, finding := range findings {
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
