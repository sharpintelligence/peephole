package action

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	toolAdvisoriesName = "advisories of the tool's own repository"
	reasonNoList       = "GitHub did not list the advisories of the tool's repository"
)

// Repositories lists what a repository publishes about its own vulnerabilities.
type Repositories interface {
	RepositoryAdvisories(ctx context.Context, repository string) ([]github.RepositoryAdvisory, error)
}

// ToolAdvisories adds an entry to the advisory report for every version of a
// tool that a workflow passes to an action. It reads the advisories that the
// repository of the tool publishes on GitHub and nothing else, so a tool whose
// repository publishes none has an entry with nothing in it. That is no sign
// that the tool has no vulnerabilities.
//
// The ranges of such an advisory are text that a maintainer typed. One that
// cannot be read counts as covering the new version only, so the advisory is new.
type ToolAdvisories struct {
	GitHub Repositories
	Now    func() time.Time

	answers map[string]toolAnswer
}

type toolAnswer struct {
	asked   time.Time
	entries []github.RepositoryAdvisory
}

// Name names the lookup when it fails.
func (a *ToolAdvisories) Name() string {
	return toolAdvisoriesName
}

// Enrich compares the old and the new version of every tool with the
// advisories of its repository. A tool whose list cannot be read is left
// unscanned, and the first such failure is returned.
func (a *ToolAdvisories) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	var failures []error
	for _, update := range snapshot.Updates {
		if update.Datasource != facts.GitHubReleases {
			continue
		}
		if snapshot.Advisories == nil {
			snapshot.Advisories = &facts.AdvisoryReport{}
		}
		entry := facts.UpdateAdvisories{Update: update.Key(), Unscanned: reasonNoList}
		answer, err := a.ask(ctx, update.Package)
		if err == nil {
			entry = compare(update, answer)
		}
		failures = append(failures, err)
		snapshot.Advisories.Updates = append(snapshot.Advisories.Updates, entry)
	}
	return errors.Join(failures...)
}

func (a *ToolAdvisories) ask(ctx context.Context, repository string) (toolAnswer, error) {
	now, name := a.Now(), strings.ToLower(repository)
	if known, found := a.answers[name]; found && now.Sub(known.asked) < answerLifetime {
		return known, nil
	}
	entries, err := a.GitHub.RepositoryAdvisories(ctx, repository)
	if err != nil {
		return toolAnswer{}, err
	}
	if a.answers == nil || len(a.answers) >= maxRemembered {
		a.answers = map[string]toolAnswer{}
	}
	a.answers[name] = toolAnswer{asked: now, entries: entries}
	return a.answers[name], nil
}

func compare(update facts.Update, answer toolAnswer) facts.UpdateAdvisories {
	result := facts.UpdateAdvisories{Update: update.Key(), Scanner: toolAdvisoriesName, ScannedAt: answer.asked, DataFrom: answer.asked}
	for _, entry := range answer.entries {
		if entry.WithdrawnAt != nil {
			continue
		}
		advisory := facts.Advisory{ID: entry.ID, Severity: facts.Unrated, Fix: facts.FixUnknown, Package: update.Package, URL: entry.URL}
		if severity, rated := severities[entry.Severity]; rated {
			advisory.Severity = severity
		}
		if entry.CVE != "" {
			advisory.Aliases = []string{entry.CVE}
		}
		switch changeOf(entry, update) {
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

// effect says what an advisory means for an update, the worst first.
type effect int

const (
	introduced effect = iota
	unchanged
	fixed
	unaffected
)

// changeOf judges every range of an advisory by itself, whatever package it is
// written for: the repository is the tool. A range that cannot be read may
// cover the new version alone, and so may an advisory without any range, so
// the advisory is new.
func changeOf(entry github.RepositoryAdvisory, update facts.Update) effect {
	found := unaffected
	if len(entry.Vulnerabilities) == 0 {
		return introduced
	}
	for _, vulnerable := range entry.Vulnerabilities {
		before, after := reachOf(vulnerable.Range, update.OldVersion), reachOf(vulnerable.Range, update.NewVersion)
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
