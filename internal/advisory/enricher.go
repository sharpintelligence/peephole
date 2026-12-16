package advisory

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	enricherName     = "image scan"
	reasonNotAnImage = "only container images are scanned"
	reasonNoAnswer   = "the result of the image scan could not be read"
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
	Images    []Image
}

// Source returns the scan of the old and the new image of an update. Any
// error means that the update is unscanned.
type Source interface {
	Scan(ctx context.Context, update facts.Update) (Scan, error)
}

// Enricher adds an advisory report to a snapshot. Every update gets an entry, with the reason if it has no result.
type Enricher struct {
	Images Source
	Logger *slog.Logger
}

// Name says what is missing when Enrich fails.
func (e *Enricher) Name() string {
	return enricherName
}

// Enrich looks up every update. It fails only if ctx ended; anything else leaves that update unscanned.
func (e *Enricher) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	report := &facts.AdvisoryReport{}
	for _, update := range snapshot.Updates {
		entry := facts.UpdateAdvisories{Update: update.Key()}
		scan, err := e.scan(ctx, update)
		var unscanned *UnscannedError
		switch {
		case err == nil:
			found := Compare(scan.Images)
			entry.Scanner, entry.ScannedAt, entry.DataFrom = scan.Scanner, scan.ScannedAt, scan.DataFrom
			entry.Fixed, entry.Introduced, entry.Unchanged = found.Fixed, found.Introduced, found.Unchanged
			entry.Lost, entry.NotJudged = found.Lost, found.NotJudged
		case ctx.Err() != nil:
			return err
		case errors.As(err, &unscanned):
			entry.Unscanned = unscanned.Reason
		default:
			e.Logger.WarnContext(ctx, "image scan not read", "package", update.Package, "error", err)
			entry.Unscanned = reasonNoAnswer
		}
		report.Updates = append(report.Updates, entry)
	}
	snapshot.Advisories = report
	return nil
}

func (e *Enricher) scan(ctx context.Context, update facts.Update) (Scan, error) {
	if update.Datasource != facts.Container {
		return Scan{}, &UnscannedError{Reason: reasonNotAnImage}
	}
	return e.Images.Scan(ctx, update)
}
