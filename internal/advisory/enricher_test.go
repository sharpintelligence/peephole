package advisory_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
)

type source struct {
	scan advisory.Scan
	err  error
}

func (s source) Scan(context.Context, facts.Update) (advisory.Scan, error) { return s.scan, s.err }

func TestEnricherCoversEveryUpdate(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	image := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.1"}
	scanned := advisory.Scan{Scanner: "test", ScannedAt: now, DataFrom: now, Images: []advisory.Image{{
		Old: advisory.Contents{Packages: packages("npm:a|1", "npm:b|"), Findings: []advisory.Finding{finding("npm:a", facts.High, "CVE-1")}},
		New: advisory.Contents{Packages: packages("npm:b|")},
	}}}
	for name, test := range map[string]struct {
		update facts.Update
		source source
		want   string
	}{
		"image":              {image, source{scan: scanned}, ""},
		"not an image":       {facts.Update{Datasource: facts.Unrecognised, Package: "a"}, source{scan: scanned}, "only container images are scanned"},
		"no result yet":      {image, source{err: &advisory.UnscannedError{Reason: "not finished"}}, "not finished"},
		"database not there": {image, source{err: errors.New("password is hunter2")}, "the result of the image scan could not be read"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			enricher := &advisory.Enricher{Images: test.source, Logger: slog.New(slog.DiscardHandler)}
			snapshot := facts.Snapshot{Updates: []facts.Update{test.update}}
			if err := enricher.Enrich(t.Context(), &snapshot); err != nil || enricher.Name() == "" {
				t.Fatal(err)
			}
			entry, found := snapshot.Advisories.For(test.update)
			if !found || entry.Unscanned != test.want || (entry.Scanner == "") != (test.want != "") {
				t.Errorf("entry = %+v", entry)
			}
			if test.want == "" && (len(entry.Fixed) != 1 || len(entry.Lost) != 1 || len(entry.NotJudged) != 1 || !entry.DataFrom.Equal(now)) {
				t.Errorf("entry = %+v", entry)
			}
		})
	}
}

func TestEnricherStopsWithItsContext(t *testing.T) {
	t.Parallel()

	ctx, stop := context.WithCancel(t.Context())
	stop()
	snapshot := facts.Snapshot{Updates: []facts.Update{{Datasource: facts.Container}}}
	if err := (&advisory.Enricher{Images: source{err: context.Canceled}}).Enrich(ctx, &snapshot); err == nil || snapshot.Advisories != nil {
		t.Errorf("error = %v, report = %v", err, snapshot.Advisories)
	}
}
