package report_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/report"
)

// TestABrokenReportDoesNotEndTheProcess runs a scheduler without a publisher.
func TestABrokenReportDoesNotEndTheProcess(t *testing.T) {
	t.Parallel()

	var log bytes.Buffer
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	(&report.Scheduler{Logger: slog.New(slog.NewTextHandler(&log, nil)), Tick: time.Millisecond}).Run(ctx)
	if strings.Count(log.String(), "weekly report") < 2 {
		t.Errorf("log = %s", log.String())
	}
}
