package replay

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/imagescan"
)

// ErrScans means that scans.json does not follow the contract of scan workers.
var ErrScans = errors.New("invalid " + ScansName)

// Scan is what a scan worker answered about one pair of images: either a
// failure or a report.
type Scan struct {
	imagescan.Target
	Failure imagescan.Failure `json:"failure,omitempty"`
	*imagescan.Report
}

// ReadScans reads a list of scans. None may rest on data from after a moment.
func ReadScans(path string, until time.Time) ([]Scan, error) {
	content, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var scans []Scan
	if err := json.Unmarshal(content, &scans, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrScans, err)
	}
	for _, scan := range scans {
		if (scan.Failure == "") == (scan.Report == nil) || scan.Image == "" || scan.OldDigest == "" || scan.NewDigest == "" {
			return nil, fmt.Errorf("%w: %q needs image, old_digest, new_digest and either a failure or a report", ErrScans, scan.Image)
		}
		if scan.Report == nil {
			continue
		}
		if err := scan.Validate(until, scan.Platforms); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrScans, scan.Image, err)
		}
		if scan.DatabaseBuiltAt.After(until) {
			return nil, fmt.Errorf("%w: the data of %s is from after as_of", ErrScans, scan.Image)
		}
	}
	return scans, nil
}

// WantScan implements imagescan.Wanted with the recorded scans.
func (p *playback) WantScan(_ context.Context, target imagescan.Target) (imagescan.State, error) {
	index := slices.IndexFunc(p.recorded.scans, func(scan Scan) bool {
		return facts.Container.SamePackage(scan.Image, target.Image) && scan.OldDigest == target.OldDigest && scan.NewDigest == target.NewDigest
	})
	if index < 0 {
		return imagescan.State{}, nil
	}
	p.used[scanKey(index)] = true
	scan := p.recorded.scans[index]
	return imagescan.State{Report: scan.Report, ScannedAt: p.recorded.AsOf, Failure: scan.Failure}, nil
}

func scanKey(index int) string {
	return fmt.Sprintf("scan %d", index)
}
