// Package advisory works out which vulnerabilities a scanner no longer
// reports, newly reports and still reports after an update, and whether the
// scanner could judge the new version at all.
package advisory

import (
	"cmp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const cvePrefix = "CVE-"

// Finding is one vulnerability that a database reports for one package.
type Finding struct {
	ID        string         `json:"id"`
	Aliases   []string       `json:"aliases,omitempty"`
	Severity  facts.Severity `json:"severity"`
	Exploited bool           `json:"known_exploited,omitempty"`
	Fix       facts.FixState `json:"fix"`
	Package   string         `json:"package"`
	URL       string         `json:"url,omitempty"`
}

// Package is one entry of the package list of an image. Origin is the source
// package it was built from, if its distribution says so.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Origin  string `json:"origin,omitempty"`
}

// Contents is what a scanner found in one image. System is the distribution
// and its version, such as "debian 13". With SystemUnsupported the
// database lacks vulnerabilities of its distribution. Settings are the entries
// of the image configuration, and nil if they are not known.
type Contents struct {
	Packages          []Package        `json:"packages"`
	Findings          []Finding        `json:"findings"`
	SystemUnsupported bool             `json:"system_unsupported,omitempty"`
	System            string           `json:"system,omitempty"`
	Settings          []rootfs.Setting `json:"settings,omitzero"`
}

// Programs says what the old image can start and the new one cannot.
// MissingAtStart is the program the new image's own entrypoint or command needs.
type Programs struct {
	Gone           []string `json:"gone"`
	MissingAtStart string   `json:"missing_at_start,omitempty"`
}

// ChangedFiles says which files differ between the old and the new image. Changed can
// be fewer than Total. Replaced counts those that are left out because they
// belong to a package of the distribution that has another version. Kept names
// the packages without a usable version of which no file differs.
type ChangedFiles struct {
	Changed  []rootfs.FileChange `json:"changed"`
	Total    int                 `json:"total"`
	Replaced int                 `json:"replaced"`
	Kept     []string            `json:"kept,omitempty"`
}

// Image is the old and the new image for one platform. Programs and Files are nil if the files could not be compared.
type Image struct {
	Platform string        `json:"platform"`
	Old      Contents      `json:"old"`
	New      Contents      `json:"new"`
	Programs *Programs     `json:"programs"`
	Files    *ChangedFiles `json:"files,omitempty"`
}

// Comparison is the difference between two sets of images. Lost is what
// disappeared, as a fact. Unreadable says what could be judged in the old
// images only. NotJudged says what nobody knows.
type Comparison struct {
	Balances   []facts.Balance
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

// Compare matches findings by vulnerability, whatever name each database uses
// for it. A vulnerability is introduced if the old image for the same platform
// has it in no package, and fixed if no new image has it any more. One that
// moved to another package is unchanged.
func Compare(images []Image) Comparison {
	var all []Finding
	for _, image := range images {
		all = append(all, slices.Concat(image.Old.Findings, image.New.Findings)...)
	}
	names := newNames(all)
	remaining := map[string]bool{}
	for _, image := range images {
		for name := range names.group(image.New.Findings).byVulnerability() {
			remaining[name] = true
		}
	}
	var result Comparison
	outcomes := map[problem]outcome{}
	for _, image := range images {
		old, current := names.group(image.Old.Findings), names.group(image.New.Findings)
		known := old.byVulnerability()
		result.Balances = append(result.Balances, newBalance(image.Platform, known, current.byVulnerability()))
		for found, findings := range old {
			reached := fixed
			if remaining[found.vulnerability] {
				reached = unchanged
			}
			outcomes[found] = outcomes[found].add(reached, findings)
		}
		for found, findings := range current {
			reached := unchanged
			if _, before := known[found.vulnerability]; !before {
				reached = introduced
			}
			outcomes[found] = outcomes[found].add(reached, findings)
		}
	}
	for found, reached := range outcomes {
		advisory := describe(found, reached.findings)
		switch reached.state {
		case introduced:
			result.Introduced = append(result.Introduced, advisory)
		case unchanged:
			result.Unchanged = append(result.Unchanged, advisory)
		case fixed:
			result.Fixed = append(result.Fixed, advisory)
		}
	}
	for _, list := range [][]facts.Advisory{result.Fixed, result.Introduced, result.Unchanged} {
		slices.SortFunc(list, bySeverity)
	}
	result.Lost, result.Unreadable, result.NotJudged = comparePackages(images)
	return result
}

func (o occurrences) byVulnerability() map[string][]Finding {
	grouped := map[string][]Finding{}
	for found, findings := range o {
		grouped[found.vulnerability] = append(grouped[found.vulnerability], findings...)
	}
	return grouped
}

func newBalance(platform string, before, after map[string][]Finding) facts.Balance {
	balance := facts.Balance{Platform: platform}
	for _, findings := range before {
		count(&balance.Before, findings)
	}
	for name, findings := range after {
		count(&balance.After, findings)
		if _, known := before[name]; known {
			continue
		}
		count(&balance.New, findings)
		if slices.ContainsFunc(findings, isExploited) {
			balance.NewExploited++
		}
	}
	return balance
}

func count(counts *facts.Counts, findings []Finding) {
	switch highest(findings) {
	case facts.Critical:
		counts.Critical++
	case facts.High:
		counts.High++
	case facts.Moderate, facts.Low, facts.Unrated:
	}
}

func isExploited(finding Finding) bool {
	return finding.Exploited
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

// highest settles what databases disagree about, for the old and the new image alike.
func highest(findings []Finding) facts.Severity {
	severity := facts.Unrated
	for _, finding := range findings {
		if finding.Severity.Rank() > severity.Rank() {
			severity = finding.Severity
		}
	}
	return severity
}

func describe(found problem, findings []Finding) facts.Advisory {
	findings = slices.Clone(findings)
	slices.SortStableFunc(findings, func(first, second Finding) int { return cmp.Compare(first.ID, second.ID) })
	advisory := facts.Advisory{ID: found.vulnerability, Package: found.packageName, Severity: highest(findings), Exploited: slices.ContainsFunc(findings, isExploited), Fix: facts.FixUnknown}
	for _, finding := range findings {
		advisory.URL = cmp.Or(advisory.URL, finding.URL)
		if advisory.Fix == facts.FixUnknown || finding.Fix == facts.FixAvailable {
			advisory.Fix = cmp.Or(finding.Fix, facts.FixUnknown)
		}
		for _, name := range finding.names() {
			if name != advisory.ID && !isCVE(name) {
				advisory.Aliases = append(advisory.Aliases, name)
			}
		}
	}
	slices.Sort(advisory.Aliases)
	advisory.Aliases = slices.Compact(advisory.Aliases)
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
