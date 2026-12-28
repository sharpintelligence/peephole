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
	databaseName   = "GitHub advisory database"
	reasonNoAnswer = "the GitHub advisory database did not answer"
	ecosystem      = "actions"
	reviewedType   = "reviewed"
	malwareType    = "malware"
	answerLifetime = 30 * time.Minute
)

var (
	errEmptyDatabase = errors.New("the list of advisories about actions is empty")
	hostInName       = regexp.MustCompile(`^(?:https?://)?(?:www\.)?github\.com/`)
	severities       = map[string]facts.Severity{"critical": facts.Critical, "high": facts.High, "medium": facts.Moderate, "low": facts.Low}
)

// Database lists the entries of GitHub's global advisory database, and says
// which repository a name leads to today.
type Database interface {
	Repository(ctx context.Context, name string) (github.Repository, error)
	Advisories(ctx context.Context, ecosystem, kind string) ([]github.GlobalAdvisory, error)
}

// Advisories adds an entry for every action to the advisory report. Other
// updates are left to the scanners that know them.
//
// It reads all entries about actions and searches them here. GitHub is then
// never asked about the actions in use, and an entry is found however it
// spells the name.
type Advisories struct {
	Database Database
	Now      func() time.Time

	asked      time.Time
	entries    []github.GlobalAdvisory
	identities map[string]int64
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
	entries := slices.Concat(reviewed, malware)
	identities, err := a.identify(ctx, entries)
	if err != nil {
		return err
	}
	a.asked, a.entries, a.identities = now, entries, identities
	return nil
}

// identify asks which repository every listed name leads to. GitHub follows
// the former names of a repository, but does not list them.
func (a *Advisories) identify(ctx context.Context, entries []github.GlobalAdvisory) (map[string]int64, error) {
	identities := map[string]int64{}
	for _, entry := range entries {
		for _, name := range AdvisedRepositories(entry) {
			if _, known := identities[name]; known {
				continue
			}
			repository, err := a.Database.Repository(ctx, name)
			if err != nil && !errors.Is(err, github.ErrNotFound) {
				return nil, err
			}
			identities[name] = repository.ID
		}
	}
	return identities, nil
}

// AdvisedRepositories returns the repositories an entry of the advisory
// database names, in lower case. What is no name of a repository is left out.
func AdvisedRepositories(entry github.GlobalAdvisory) []string {
	var names []string
	for _, vulnerable := range entry.Vulnerabilities {
		if name := facts.ActionRepository(normalized(vulnerable.Package.Name)); github.ValidRepository(name) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// Advises reports whether an entry of the advisory database counts for an
// action by the names it lists alone. A listed name covers everything below
// it, so one that is only an owner is about every action of that owner.
func Advises(entry github.GlobalAdvisory, name string) bool {
	for _, vulnerable := range entry.Vulnerabilities {
		if vulnerable.Package.Ecosystem == ecosystem && above(normalized(vulnerable.Package.Name), strings.ToLower(name)) {
			return true
		}
	}
	return false
}

func (a *Advisories) lookUp(update facts.Update) facts.UpdateAdvisories {
	identity := update.Release.RepositoryID
	result := facts.UpdateAdvisories{Update: update.Key(), Scanner: databaseName, ScannedAt: a.asked, DataFrom: a.asked}
	for _, entry := range a.entries {
		if entry.WithdrawnAt != nil {
			continue
		}
		before, after := a.affects(entry, update, identity, update.OldVersion), a.affects(entry, update, identity, update.NewVersion)
		advisory := describe(entry, update.Package)
		switch {
		case after != outside && (before != inside || advisory.Exploited):
			result.Introduced = append(result.Introduced, advisory)
		case after != outside:
			result.Unchanged = append(result.Unchanged, advisory)
		case before == inside:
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

func (a *Advisories) affects(entry github.GlobalAdvisory, update facts.Update, identity int64, current string) reach {
	found := outside
	for _, vulnerable := range entry.Vulnerabilities {
		if vulnerable.Package.Ecosystem == ecosystem && a.covers(vulnerable.Package.Name, update.Package, identity) {
			found = max(found, reachOf(vulnerable.Range, current))
		}
	}
	return found
}

// covers compares names the way people enter them, also as an address. An
// entry about a repository is about every action in it, and one about an
// earlier name of the repository counts as well.
func (a *Advisories) covers(listed, name string, identity int64) bool {
	listed, name = normalized(listed), strings.ToLower(name)
	if known, resolved := a.identities[facts.ActionRepository(listed)]; resolved && known == identity && identity != 0 {
		listed = strings.ToLower(facts.ActionRepository(name)) + strings.TrimPrefix(listed, facts.ActionRepository(listed))
	}
	return above(listed, name)
}

func above(listed, name string) bool {
	return listed != "" && (name == listed || strings.HasPrefix(name, listed+"/"))
}

func normalized(listed string) string {
	return strings.TrimSuffix(hostInName.ReplaceAllString(strings.ToLower(listed), ""), "/")
}
