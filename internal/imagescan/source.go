package imagescan

import (
	"context"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	reasonNotConfigured = "no scan worker is configured"
	reasonNoDigest      = "the old and the new image must both be pinned by digest"
	reasonUnfinished    = "the image scan has not finished"
)

// State is what is known about a target. Report is the latest success, Failure
// is set if an attempt after it failed.
type State struct {
	Report    *Report
	ScannedAt time.Time
	Failure   Failure
}

// Wanted records which scans are needed.
type Wanted interface {
	// WantScan asks for a scan, unless it is already known or on its way, and returns its state.
	WantScan(ctx context.Context, target Target) (State, error)
}

// Source is the advisory source for container images. It never reads an
// image: it uses what a worker delivered.
type Source struct {
	Scans     Wanted
	Platforms []string
}

// Scan implements advisory.Source.
func (s *Source) Scan(ctx context.Context, _ string, update facts.Update) (advisory.Scan, error) {
	if s.Scans == nil {
		return advisory.Scan{}, &advisory.UnscannedError{Reason: reasonNotConfigured}
	}
	if !digestPattern.MatchString(update.OldDigest) || !digestPattern.MatchString(update.NewDigest) {
		return advisory.Scan{}, &advisory.UnscannedError{Reason: reasonNoDigest}
	}
	state, err := s.Scans.WantScan(ctx, Target{Image: update.Datasource.Canonical(update.Package), OldDigest: update.OldDigest, NewDigest: update.NewDigest, Platforms: s.Platforms})
	if err != nil {
		return advisory.Scan{}, err
	}
	if state.Report == nil {
		return advisory.Scan{}, &advisory.UnscannedError{Reason: state.reason()}
	}
	return advisory.Scan{
		Scanner: state.Report.Scanner, ScannedAt: state.ScannedAt, DataFrom: state.Report.DatabaseBuiltAt,
		Before: state.Report.Old, After: state.Report.New,
	}, nil
}

func (s State) reason() string {
	if text, failed := failureTexts[s.Failure]; failed {
		return text
	}
	return reasonUnfinished
}
