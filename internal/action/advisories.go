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
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	databaseName      = "GitHub advisory database"
	reasonNoAnswer    = "the GitHub advisory database did not answer"
	ecosystem         = "actions"
	reviewedType      = "reviewed"
	malwareType       = "malware"
	answerLifetime    = 30 * time.Minute
	versionComponents = 3
	rangeSeparator    = ","
)

var (
	errEmptyDatabase = errors.New("the list of advisories about actions is empty")
	hostInName       = regexp.MustCompile(`^(?:https?://)?(?:www\.)?github\.com/`)
	versionLimit     = regexp.MustCompile(`^\s*(<=|>=|<|>|=)\s*v?([0-9]+(?:\.[0-9]+)*)(\S*)\s*$`)
	severities       = map[string]facts.Severity{"critical": facts.Critical, "high": facts.High, "medium": facts.Moderate, "low": facts.Low}
)

// Database lists the entries of GitHub's global advisory database.
type Database interface {
	Advisories(ctx context.Context, ecosystem, kind string) ([]github.GlobalAdvisory, error)
}

// Advisories adds an entry for every action to the advisory report. Other
// updates are left to the scanners that know them.
//
// It reads all entries about actions and searches them here. The database is
// then never asked about a single action, and an entry is found however it
// spells the name.
type Advisories struct {
	Database Database
	Now      func() time.Time

	asked   time.Time
	entries []github.GlobalAdvisory
}

// Name names the lookup when it fails.
func (a *Advisories) Name() string {
	return databaseName
}

// Enrich compares the old and the new version of every action. When the
// database does not answer, all of them are left unscanned.
func (a *Advisories) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	actions := slices.DeleteFunc(slices.Clone(snapshot.Updates), func(update facts.Update) bool { return update.Datasource != facts.GitHubActions })
	if len(actions) == 0 {
		return nil
	}
	err := a.refresh(ctx)
	if snapshot.Advisories == nil {
		snapshot.Advisories = &facts.AdvisoryReport{}
	}
	for _, update := range actions {
		entry := facts.UpdateAdvisories{Update: update.Key(), Unscanned: reasonNoAnswer}
		if err == nil {
			entry = a.lookUp(update)
		}
		snapshot.Advisories.Updates = append(snapshot.Advisories.Updates, entry)
	}
	return err
}

func (a *Advisories) refresh(ctx context.Context) error {
	now := a.Now()
	if len(a.entries) > 0 && now.Sub(a.asked) < answerLifetime {
		return nil
	}
	reviewed, err := a.Database.Advisories(ctx, ecosystem, reviewedType)
	if err != nil {
		return err
	}
	if len(reviewed) == 0 {
		return errEmptyDatabase
	}
	malware, err := a.Database.Advisories(ctx, ecosystem, malwareType)
	if err != nil {
		return err
	}
	a.asked, a.entries = now, slices.Concat(reviewed, malware)
	return nil
}

func (a *Advisories) lookUp(update facts.Update) facts.UpdateAdvisories {
	result := facts.UpdateAdvisories{Update: update.Key(), Scanner: databaseName, ScannedAt: a.asked, DataFrom: a.asked}
	for _, entry := range a.entries {
		if entry.WithdrawnAt != nil {
			continue
		}
		before, after := affects(entry, update.Package, update.OldVersion), affects(entry, update.Package, update.NewVersion)
		advisory := describe(entry, update.Package)
		switch {
		case after && (!before || advisory.Exploited):
			result.Introduced = append(result.Introduced, advisory)
		case after:
			result.Unchanged = append(result.Unchanged, advisory)
		case before:
			result.Fixed = append(result.Fixed, advisory)
		}
	}
	return result
}

func describe(entry github.GlobalAdvisory, name string) facts.Advisory {
	found := facts.Advisory{ID: entry.ID, Severity: facts.Unrated, Exploited: entry.Type == malwareType, Fix: facts.FixUnknown, Package: name, URL: entry.URL}
	if severity, rated := severities[entry.Severity]; rated {
		found.Severity = severity
	}
	if entry.CVE != "" {
		found.Aliases = []string{entry.CVE}
	}
	return found
}

func affects(entry github.GlobalAdvisory, name, current string) bool {
	for _, vulnerable := range entry.Vulnerabilities {
		if vulnerable.Package.Ecosystem == ecosystem && covers(vulnerable.Package.Name, name) && inRange(vulnerable.Range, current) {
			return true
		}
	}
	return false
}

// covers compares names the way people enter them, also as an address. An
// entry about a repository is about every action in it.
func covers(listed, name string) bool {
	listed = strings.TrimSuffix(hostInName.ReplaceAllString(strings.ToLower(listed), ""), "/")
	name = strings.ToLower(name)
	return listed != "" && (name == listed || strings.HasPrefix(name, listed+"/"))
}

// inRange reports whether a version is in a range such as ">= 1.0, < 2.3.1".
// What it cannot read counts as affected.
func inRange(versions, current string) bool {
	for limit := range strings.SplitSeq(versions, rangeSeparator) {
		match := versionLimit.FindStringSubmatch(limit)
		if match == nil {
			return true
		}
		if !satisfies(match[1], match[2], match[3], current) {
			return false
		}
	}
	return true
}

func satisfies(operator, numbers, suffix, current string) bool {
	limit, _ := version.Parse(padded(numbers))
	parsed, readable := version.Parse(current)
	if !readable {
		return true
	}
	order := parsed.Compare(limit)
	if order == 0 && (suffix != "" || parsed.Prerelease()) {
		return true
	}
	switch operator {
	case "<":
		return order < 0
	case "<=":
		return order <= 0
	case ">":
		return order > 0
	case ">=":
		return order >= 0
	default:
		return order == 0
	}
}

// padded makes 41 and 41.0.0 the same version.
func padded(numbers string) string {
	for strings.Count(numbers, ".")+1 < versionComponents {
		numbers += ".0"
	}
	return numbers
}
