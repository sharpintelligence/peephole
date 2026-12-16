package advisory

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	enricherName    = "advisory scan"
	maxUpdates      = 200
	reasonNoSource  = "no advisory database covers this kind of package"
	reasonTooMany   = "the change has too many updates to look up"
	reasonNoAnswer  = "the advisory database did not answer"
	reasonNoVersion = "the version is not exact, so it cannot be looked up"
)

// UnscannedError says why an update has no result. Reason is shown to people
// and must not change from one attempt to the next.
type UnscannedError struct {
	Reason string
}

// Error implements error.
func (e *UnscannedError) Error() string {
	return e.Reason
}

// Scan is the result for one update.
type Scan struct {
	Scanner   string
	ScannedAt time.Time
	DataFrom  time.Time
	Before    []Finding
	After     []Finding
}

// Source looks up what is known about the old and the new version of an
// update. Any error means that the update is unscanned.
type Source interface {
	Scan(ctx context.Context, repository string, update facts.Update) (Scan, error)
}

// Enricher adds an advisory report to a snapshot. Every update gets an entry, with the reason if it has no result.
type Enricher struct {
	Sources map[facts.Datasource]Source
	Logger  *slog.Logger
}

// Name says what is missing when Enrich fails.
func (e *Enricher) Name() string {
	return enricherName
}

// Enrich looks up every update. It fails only if GitHub must not be asked
// again or ctx ended; anything else leaves that update unscanned.
func (e *Enricher) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	report := &facts.AdvisoryReport{}
	for _, update := range snapshot.Updates {
		entry := facts.UpdateAdvisories{Update: update.Key()}
		scan, err := e.scan(ctx, snapshot, update)
		var unscanned *UnscannedError
		switch {
		case err == nil:
			difference := Compare(scan.Before, scan.After)
			entry.Scanner, entry.ScannedAt, entry.DataFrom = scan.Scanner, scan.ScannedAt, scan.DataFrom
			entry.Fixed, entry.Introduced, entry.Unchanged = difference.Fixed, difference.Introduced, difference.Unchanged
		case stops(ctx, err):
			return err
		case errors.As(err, &unscanned):
			entry.Unscanned = unscanned.Reason
		default:
			e.Logger.WarnContext(ctx, "advisory lookup failed", "package", update.Package, "error", err)
			entry.Unscanned = reasonNoAnswer
		}
		report.Updates = append(report.Updates, entry)
	}
	snapshot.Advisories = report
	return nil
}

func stops(ctx context.Context, err error) bool {
	var limited *github.RateLimitError
	return ctx.Err() != nil || errors.As(err, &limited) || errors.Is(err, github.ErrCredentials)
}

func (e *Enricher) scan(ctx context.Context, snapshot *facts.Snapshot, update facts.Update) (Scan, error) {
	if len(snapshot.Updates) > maxUpdates {
		return Scan{}, &UnscannedError{Reason: reasonTooMany}
	}
	source, found := e.Sources[update.Datasource]
	if !found {
		return Scan{}, &UnscannedError{Reason: reasonNoSource}
	}
	return source.Scan(ctx, snapshot.Subject.Repository, update)
}
