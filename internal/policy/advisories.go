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
	clockTolerance     = 10 * time.Minute
)

// Advisories says which introduced advisories hold an update and how old
// advisory data may be.
type Advisories struct {
	HoldIntroduced facts.Severity       `yaml:"hold_introduced"`
	MaxDatabaseAge *strictyaml.Duration `yaml:"max_database_age"`
}

// MaxDatabaseAge is the age from which advisory data counts as no scan.
func (p *Policy) MaxDatabaseAge() time.Duration {
	return time.Duration(*p.Advisories.MaxDatabaseAge)
}

func (a *Advisories) applyDefaults() {
	if a.HoldIntroduced == "" {
		a.HoldIntroduced = facts.Low
	}
	if a.MaxDatabaseAge == nil {
		age := strictyaml.Duration(defaultDatabaseAge)
		a.MaxDatabaseAge = &age
	}
}

func (a *Advisories) problems(found *problemList) {
	if !a.HoldIntroduced.Rated() {
		found.add("advisories.hold_introduced: unknown severity %q", a.HoldIntroduced)
	}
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
	case scan.DataFrom.IsZero() || scan.DataFrom.After(e.now.Add(clockTolerance)) || e.now.Sub(scan.DataFrom) > e.policy.MaxDatabaseAge():
		return scan, "the advisory data is older than the policy allows"
	default:
		return scan, ""
	}
}

func (e examination) advisoriesUnscanned() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		if _, problem := e.scanOf(update); problem != "" {
			found = append(found, describe(update)+": "+problem)
		}
	}
	return found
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

func (e examination) advisoryIntroduced() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		scan, _ := e.scanOf(update)
		for _, advisory := range scan.Introduced {
			if advisory.Severity.Rank() >= e.policy.Advisories.HoldIntroduced.Rank() {
				found = append(found, fmt.Sprintf("%s (%s) in %s, with %s", advisory.ID, advisory.Severity, advisory.Package, describe(update)))
			}
		}
	}
	return found
}
