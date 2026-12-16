package report

import (
	"context"
	"log/slog"
	"time"
)

const scheduleTick = 10 * time.Minute

// Scheduler publishes the report of the latest finished week once its hour
// has come. It checks regularly, so a peephole that was down on Monday still
// publishes when it starts; the claims keep every week to one report.
type Scheduler struct {
	Hour      int
	Options   Options
	Publisher *Publisher
	Logger    *slog.Logger
	Tick      time.Duration
}

// Run checks until ctx ends.
func (s *Scheduler) Run(ctx context.Context) {
	tick := s.Tick
	if tick == 0 {
		tick = scheduleTick
	}
	for {
		s.Once(ctx)
		timer := time.NewTimer(tick)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// Once publishes the due week, if it has not been published.
func (s *Scheduler) Once(ctx context.Context) {
	period := DueWeek(s.Options.Now(), s.Hour)
	err := s.Publisher.Publish(ctx, period, func(ctx context.Context) (Report, error) {
		return Build(ctx, s.Options, period)
	})
	if err != nil {
		s.Logger.ErrorContext(ctx, "report not published", "week", period.Key(), "error", err)
	}
}
