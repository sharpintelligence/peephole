package action

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	toolLookupName     = "advisories of the tools"
	toolAdvisoriesName = "advisories of the tool's own repository"
	reasonNoList       = "GitHub did not list the advisories of the tool's repository"
	goEcosystem        = "go"
)

var majorOfModule = regexp.MustCompile(`/v([2-9]|[1-9][0-9]+)$`)

// ToolDatabase lists what a repository publishes about its own
// vulnerabilities, and what GitHub's global advisory database has about a
// package.
type ToolDatabase interface {
	RepositoryAdvisories(ctx context.Context, repository string) ([]github.RepositoryAdvisory, error)
	AdvisoriesAbout(ctx context.Context, ecosystem, kind, name string) ([]github.GlobalAdvisory, error)
}

// ToolAdvisories adds an entry to the advisory report for every version of a
// tool that a workflow passes to an action. It reads the advisories that the
// repository of the tool publishes on GitHub, and the entries of the global
// database about the packages that the policy names for the tool. A tool about
// which neither says anything has an entry with nothing in it. That is no sign
// that the tool has no vulnerabilities.
//
// The ranges of such an advisory are text that a maintainer typed. One that
// cannot be read counts as covering the new version only, so the advisory is new.
type ToolAdvisories struct {
	GitHub ToolDatabase
	Now    func() time.Time

	own    answers[github.RepositoryAdvisory]
	global answers[github.GlobalAdvisory]
}

// answers keeps lists of entries for a while, each with the time at which it
// was asked for.
type answers[Entry any] map[string]answer[Entry]

type answer[Entry any] struct {
	asked   time.Time
	entries []Entry
}

func (a *answers[Entry]) ask(name string, now time.Time, list func() ([]Entry, error)) (answer[Entry], error) {
	if known, found := (*a)[name]; found && now.Sub(known.asked) < answerLifetime {
		return known, nil
	}
	entries, err := list()
	if err != nil {
		return answer[Entry]{}, err
	}
	if *a == nil || len(*a) >= maxRemembered {
		*a = answers[Entry]{}
	}
	(*a)[name] = answer[Entry]{asked: now, entries: entries}
	return (*a)[name], nil
}

// Name names the lookup when it fails.
func (a *ToolAdvisories) Name() string {
	return toolLookupName
}

// Enrich compares the old and the new version of every tool with the
// advisories about it. A tool is left unscanned if one of the lists it needs
// cannot be read, and the failures are returned.
func (a *ToolAdvisories) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	var failures []error
	for _, update := range snapshot.Updates {
		if update.Datasource != facts.GitHubReleases {
			continue
		}
		if snapshot.Advisories == nil {
			snapshot.Advisories = &facts.AdvisoryReport{}
		}
		entry, err := a.lookUp(ctx, update)
		failures = append(failures, err)
		snapshot.Advisories.Updates = append(snapshot.Advisories.Updates, entry)
	}
	return errors.Join(failures...)
}

func (a *ToolAdvisories) lookUp(ctx context.Context, update facts.Update) (facts.UpdateAdvisories, error) {
	var found findings
	own, err := a.own.ask(strings.ToLower(update.Package), a.Now(), func() ([]github.RepositoryAdvisory, error) {
		return a.GitHub.RepositoryAdvisories(ctx, update.Package)
	})
	if err != nil {
		return facts.UpdateAdvisories{Update: update.Key(), Unscanned: reasonNoList}, err
	}
	for _, entry := range own.entries {
		if entry.WithdrawnAt == nil {
			found.add(describeOwn(entry, update.Package), changeOf(rangesOf(entry), update))
		}
	}
	scanner, asked := toolAdvisoriesName, own.asked
	for _, wanted := range packagesOf(update) {
		scanner = toolAdvisoriesName + " and " + databaseName
		for _, kind := range []string{reviewedType, malwareType} {
			listed, err := a.global.ask(kind+" "+strings.ToLower(wanted.String()), a.Now(), func() ([]github.GlobalAdvisory, error) {
				return a.GitHub.AdvisoriesAbout(ctx, wanted.Ecosystem, kind, wanted.Name)
			})
			if err != nil {
				return facts.UpdateAdvisories{Update: update.Key(), Unscanned: reasonNoAnswer}, err
			}
			if listed.asked.Before(asked) {
				asked = listed.asked
			}
			for _, entry := range listed.entries {
				if entry.WithdrawnAt == nil {
					found.add(describe(entry, wanted.Name), changeOf(rangesAbout(entry, wanted), update))
				}
			}
		}
	}
	result := found.report()
	result.Update, result.Scanner, result.ScannedAt, result.DataFrom = update.Key(), scanner, asked, asked
	return result, nil
}

func packagesOf(update facts.Update) []facts.AdvisoryPackage {
	if update.Tool == nil {
		return nil
	}
	return update.Tool.AdvisoryPackages
}

func describeOwn(entry github.RepositoryAdvisory, name string) facts.Advisory {
	return describe(github.GlobalAdvisory{ID: entry.ID, CVE: entry.CVE, URL: entry.URL, Severity: entry.Severity}, name)
}

// effect says what an advisory means for an update, the worst first.
type effect int

const (
	introduced effect = iota
	unchanged
	fixed
	unaffected
)

// findings has every advisory once, with the worst that any list says about it.
type findings struct {
	advisories []facts.Advisory
	effects    []effect
}

// add counts malware in the new version as new, also if the old one had it.
func (f *findings) add(advisory facts.Advisory, change effect) {
	if advisory.Exploited && change == unchanged {
		change = introduced
	}
	index := slices.IndexFunc(f.advisories, func(known facts.Advisory) bool { return known.ID == advisory.ID })
	switch {
	case index < 0:
		f.advisories, f.effects = append(f.advisories, advisory), append(f.effects, change)
	case change < f.effects[index]:
		f.advisories[index], f.effects[index] = advisory, change
	}
}

func (f *findings) report() facts.UpdateAdvisories {
	var result facts.UpdateAdvisories
	for index, advisory := range f.advisories {
		switch f.effects[index] {
		case introduced:
			result.Introduced = append(result.Introduced, advisory)
		case unchanged:
			result.Unchanged = append(result.Unchanged, advisory)
		case fixed:
			result.Fixed = append(result.Fixed, advisory)
		case unaffected:
		}
	}
	return result
}

// affected is a range of versions of one package, as an advisory gives it.
type affected struct {
	of       facts.AdvisoryPackage
	versions string
}

// arrivesWith reports whether the update moves the tool from another major
// version to the one that the path of a Go module ends with. The old version
// has another path then, and a range for this one says nothing about it.
func (a affected) arrivesWith(update facts.Update) bool {
	match := majorOfModule.FindStringSubmatch(a.of.Name)
	return match != nil && a.of.Ecosystem == goEcosystem && hasMajor(update.NewVersion, match[1]) && !hasMajor(update.OldVersion, match[1])
}

func hasMajor(current, major string) bool {
	return strings.HasPrefix(strings.TrimPrefix(current, "v"), major+".")
}

// rangesOf returns the ranges for every package that a repository lists: the
// repository is the tool.
func rangesOf(entry github.RepositoryAdvisory) []affected {
	var ranges []affected
	for _, vulnerable := range entry.Vulnerabilities {
		ranges = append(ranges, affected{facts.AdvisoryPackage{Ecosystem: vulnerable.Package.Ecosystem, Name: vulnerable.Package.Name}, vulnerable.Range})
	}
	return ranges
}

// rangesAbout returns the ranges for one package of an entry, which can be
// about other packages as well. There is none if GitHub answered with an entry
// that names the package in another way.
func rangesAbout(entry github.GlobalAdvisory, wanted facts.AdvisoryPackage) []affected {
	var ranges []affected
	for _, vulnerable := range entry.Vulnerabilities {
		if vulnerable.Package.Ecosystem == wanted.Ecosystem && strings.EqualFold(vulnerable.Package.Name, wanted.Name) {
			ranges = append(ranges, affected{wanted, vulnerable.Range})
		}
	}
	return ranges
}

// changeOf judges every range of an advisory by itself. A range that cannot be
// read may cover the new version alone, and so may an advisory without any
// range, so the advisory is new.
func changeOf(ranges []affected, update facts.Update) effect {
	found := unaffected
	if len(ranges) == 0 {
		return introduced
	}
	for _, listed := range ranges {
		before, after := reachOf(listed.versions, update.OldVersion), reachOf(listed.versions, update.NewVersion)
		if listed.arrivesWith(update) {
			before = outside
		}
		switch {
		case after != outside && before != inside:
			return introduced
		case after != outside:
			found = min(found, unchanged)
		case before == inside:
			found = min(found, fixed)
		}
	}
	return found
}
