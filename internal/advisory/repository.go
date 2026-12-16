package advisory

import (
	"context"
	"errors"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/version"
)

const repositoryScanner = "GitHub repository advisories"

// GitHub is the part of the GitHub client that lists advisories.
type GitHub interface {
	SecurityAdvisories(ctx context.Context, credentialRepository, upstream string) ([]github.SecurityAdvisory, error)
}

// Repositories looks up the advisories that the maintainers of an upstream repository published.
type Repositories struct {
	GitHub GitHub
	Now    func() time.Time
}

// Scan implements Source.
func (r *Repositories) Scan(ctx context.Context, repository string, update facts.Update) (Scan, error) {
	if !github.ValidRepository(update.Package) {
		return Scan{}, &UnscannedError{Reason: reasonNoSource}
	}
	askedAt := r.Now()
	published, err := r.GitHub.SecurityAdvisories(ctx, repository, update.Package)
	if errors.Is(err, github.ErrNotFound) {
		return Scan{}, &UnscannedError{Reason: "the advisories of the upstream repository cannot be read"}
	}
	if err != nil {
		return Scan{}, err
	}
	result := Scan{Scanner: repositoryScanner, ScannedAt: askedAt, DataFrom: askedAt}
	result.After, err = affecting(published, update.Package, update.NewVersion)
	if err == nil && update.OldVersion != "" {
		result.Before, err = affecting(published, update.Package, update.OldVersion)
	}
	return result, err
}

func affecting(published []github.SecurityAdvisory, name, wanted string) ([]Finding, error) {
	if len(published) == 0 {
		return nil, nil
	}
	candidate, valid := version.Parse(wanted)
	if !valid || version.Trim(wanted) != wanted {
		return nil, &UnscannedError{Reason: reasonNoVersion}
	}
	var findings []Finding
	for _, advisory := range published {
		affected, known := advisoryAffects(advisory, candidate)
		if !known {
			return nil, &UnscannedError{Reason: "it is unclear which versions " + advisory.ID + " affects"}
		}
		if !affected {
			continue
		}
		finding := Finding{ID: advisory.ID, Severity: parseSeverity(advisory.Severity), Package: name, URL: advisory.URL}
		if advisory.CVE != "" {
			finding.Aliases = []string{advisory.CVE}
		}
		findings = append(findings, finding)
	}
	return findings, nil
}

func advisoryAffects(advisory github.SecurityAdvisory, candidate version.Version) (affected, known bool) {
	if len(advisory.Ranges) == 0 {
		return false, false
	}
	for _, text := range advisory.Ranges {
		within, understood := affects(text, candidate)
		if !understood {
			return false, false
		}
		affected = affected || within
	}
	return affected, true
}
