package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/report"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	weekFlag    = "week"
	lastWeek    = "last"
	currentWeek = "current"
)

func runReport(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(reportCommand, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "configuration file")
	week := flags.String(weekFlag, lastWeek, "week to report")
	if err := flags.Parse(args); err != nil || *path == "" || flags.NArg() > 0 {
		return usageError(stderr, fmt.Sprintf("%s needs %s <file> and optionally --%s <week>", reportCommand, configFlag, weekFlag))
	}
	settings, _, err := config.Load(*path)
	if err != nil {
		return failure(stderr, err)
	}
	period, err := choosePeriod(*week, time.Now(), settings.ReportHour())
	if err != nil {
		return failure(stderr, err)
	}
	databaseURL, err := os.ReadFile(filepath.Clean(settings.Database.URLFile))
	if err != nil {
		return failure(stderr, fmt.Errorf("read database URL: %w", err))
	}
	database, err := store.Open(ctx, strings.TrimSpace(string(databaseURL)))
	if err != nil {
		return failure(stderr, err)
	}
	defer database.Close()
	built, err := report.Build(ctx, report.Options{
		Source: database, Deployments: report.NoDeployments{}, Repositories: settings.Repositories,
		PollInterval: settings.Interval(), Now: time.Now,
	}, period)
	if err != nil {
		return failure(stderr, err)
	}
	return write(stdout, stderr, built.Markdown())
}

func choosePeriod(week string, now time.Time, hour int) (report.Period, error) {
	switch week {
	case lastWeek:
		return report.DueWeek(now, hour), nil
	case currentWeek:
		return report.WeekContaining(now), nil
	default:
		return report.ParseWeek(week)
	}
}
