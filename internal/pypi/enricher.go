package pypi

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	scannerName    = "pypi.org"
	reasonNoAnswer = "pypi.org did not answer"
	malwarePrefix  = "MAL-"
)

// Enricher adds an entry for every package of pypi.org to the advisory
// report: the known vulnerabilities pypi.org lists for the new version and
// not for the old one, for both, and for the old one only. Malware in the new
// version counts as new even if the old one has the same entry. It reads no
// severity. Other updates are left to the scanners that know them.
type Enricher struct {
	Client *Client
	Now    func() time.Time
}

// Name names the lookup when it fails.
func (e *Enricher) Name() string {
	return "the list of known vulnerabilities of " + scannerName
}

// Enrich compares every package update. An update whose lists pypi.org does
// not give is left unscanned, for good if it does not have one of the two
// versions. It returns the first failure of the service.
func (e *Enricher) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	var failure error
	for _, update := range snapshot.Updates {
		if update.Datasource != facts.PyPI {
			continue
		}
		if snapshot.Advisories == nil {
			snapshot.Advisories = &facts.AdvisoryReport{}
		}
		entry, err := e.compare(ctx, update)
		if err != nil && failure == nil {
			failure = err
		}
		if err == nil && entry.Unscanned != "" && !entry.Final {
			snapshot.FailedSteps = append(snapshot.FailedSteps, facts.FailedStep{Step: "known vulnerabilities of " + update.Package, Cause: entry.Unscanned})
		}
		snapshot.Advisories.Updates = append(snapshot.Advisories.Updates, entry)
	}
	return failure
}

func (e *Enricher) compare(ctx context.Context, update facts.Update) (facts.UpdateAdvisories, error) {
	asked := e.Now()
	entry := facts.UpdateAdvisories{Update: update.Key()}
	var known [2][]string
	for index, release := range []string{update.OldVersion, update.NewVersion} {
		published, err := e.Client.Release(ctx, update.Package, release)
		switch {
		case errors.Is(err, ErrMissing), errors.Is(err, ErrAnother):
			entry.Unscanned, entry.Final = fmt.Sprintf("pypi.org does not have version %s, so its known vulnerabilities cannot be compared", release), true
			return entry, nil
		case err != nil:
			entry.Unscanned = reasonNoAnswer
			return entry, err
		case published.VulnerabilitiesUnknown != "":
			entry.Unscanned = published.VulnerabilitiesUnknown
			return entry, nil
		}
		known[index] = published.Vulnerabilities
	}
	entry.Scanner, entry.ScannedAt, entry.DataFrom = scannerName, asked, asked
	before, after := known[0], known[1]
	advisory := func(id string) facts.Advisory {
		return facts.Advisory{ID: id, Severity: facts.Unrated, Fix: facts.FixUnknown, Package: update.Package}
	}
	for _, id := range after {
		if slices.Contains(before, id) && !strings.HasPrefix(id, malwarePrefix) {
			entry.Unchanged = append(entry.Unchanged, advisory(id))
			continue
		}
		entry.Introduced = append(entry.Introduced, advisory(id))
	}
	for _, id := range before {
		if !slices.Contains(after, id) {
			entry.Fixed = append(entry.Fixed, advisory(id))
		}
	}
	return entry, nil
}
