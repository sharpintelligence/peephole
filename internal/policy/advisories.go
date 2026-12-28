package policy

import (
	"fmt"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/strictyaml"
)

const (
	defaultDatabaseAge = 5 * 24 * time.Hour
	minimumDatabaseAge = 24 * time.Hour
	maximumDatabaseAge = 14 * 24 * time.Hour

	outdatedData = "the advisory data is older than the policy allows"
)

// Advisories says how old vulnerability data may be. Which vulnerabilities
// hold an update is compiled in.
type Advisories struct {
	MaxDatabaseAge *strictyaml.Duration `yaml:"max_database_age"`
}

// MaxDatabaseAge is the age from which advisory data counts as no scan.
func (p *Policy) MaxDatabaseAge() time.Duration {
	return time.Duration(*p.Advisories.MaxDatabaseAge)
}

func (a *Advisories) applyDefaults() {
	if a.MaxDatabaseAge == nil {
		age := strictyaml.Duration(defaultDatabaseAge)
		a.MaxDatabaseAge = &age
	}
}

func (a *Advisories) problems(found *problemList) {
	if age := time.Duration(*a.MaxDatabaseAge); age < minimumDatabaseAge || age > maximumDatabaseAge {
		found.add("advisories.max_database_age must be between %s and %s", minimumDatabaseAge, maximumDatabaseAge)
	}
}

func (e examination) scanOf(update facts.Update) (scan facts.UpdateAdvisories, problem string) {
	scan, found := e.snapshot.Advisories.For(update)
	switch {
	case !found:
		return scan, "no advisory scan covers this update"
	case scan.Unscanned != "":
		return scan, scan.Unscanned
	case scan.DataFrom.IsZero() || scan.DataFrom.After(e.now.Add(facts.ClockTolerance)) || e.now.Sub(scan.DataFrom) > e.policy.MaxDatabaseAge():
		return scan, outdatedData
	default:
		return scan, ""
	}
}

func (e examination) advisoriesUnscanned() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		if scan, problem := e.scanOf(update); problem != "" && !scan.Final {
			found = append(found, describe(update)+": "+problem)
		}
	}
	return found
}

// scanImpossible refuses what no later scan can judge.
func (e examination) scanImpossible() []string {
	return e.statements(func(scan facts.UpdateAdvisories) []string { return one(scan.Final, "%s", scan.Unscanned) })
}

// packagesUnjudged refuses an image in which the scanner can no longer judge
// something it could judge before. Its vulnerabilities would stay unseen.
func (e examination) packagesUnjudged() []string {
	return e.statements(func(scan facts.UpdateAdvisories) []string { return scan.Unreadable })
}

func (e examination) programMissing() []string {
	return e.statements(func(scan facts.UpdateAdvisories) []string { return scan.Broken })
}

func (e examination) statements(from func(facts.UpdateAdvisories) []string) []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		scan, _ := e.scanOf(update)
		for _, text := range from(scan) {
			found = append(found, describe(update)+": "+text)
		}
	}
	return found
}

// advisoryIntroduced refuses what no number of fixes makes up for. Nobody
// rates the entries of the Go vulnerability database, and no severity is read
// from the list of pypi.org, so each of them counts as critical. An action is
// a single program that runs with a token, and so is a tool that an action
// installs in a workflow, so for them every new one counts.
func (e examination) advisoryIntroduced() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		scan, _ := e.scanOf(update)
		for _, advisory := range scan.Introduced {
			switch {
			case advisory.Exploited:
				found = append(found, fmt.Sprintf("%s: new is %s (%s, known to be exploited) in %s", describe(update), advisory.ID, advisory.Severity, advisory.Package))
			case advisory.Severity == facts.Critical, runsWithToken(update), unratedCounts(update) && advisory.Severity == facts.Unrated:
				found = append(found, fmt.Sprintf("%s: new is %s (%s) in %s", describe(update), advisory.ID, advisory.Severity, advisory.Package))
			}
		}
	}
	return found
}

func unratedCounts(update facts.Update) bool {
	return update.Datasource == facts.Go || update.Datasource == facts.PyPI
}

// moreVulnerable refuses an image that is worse than the one it replaces, on any platform.
func (e examination) moreVulnerable() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		scan, _ := e.scanOf(update)
		for _, balance := range scan.Balances {
			if balance.Worse() {
				found = append(found, fmt.Sprintf("%s: %s (%s)", describe(update), balance.Sentence(), balance.Platform))
			}
		}
	}
	return found
}

func runsWithToken(update facts.Update) bool {
	return update.Datasource == facts.GitHubActions || update.Datasource == facts.GitHubReleases
}
