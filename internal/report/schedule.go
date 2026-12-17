package report

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/sharpintelligence/peephole/internal/guard"
)

const (
	scheduleTick = 10 * time.Minute
	catchUpWeeks = 3
)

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
		_ = guard.Call(ctx, s.Logger, "weekly report", func() error {
			s.Once(ctx)
			return nil
		})
		timer := time.NewTimer(tick)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// Once publishes the due week and the few before it that were missed, oldest
// first, skipping weeks that ended before peephole first polled. A week that
// was already published costs two reads. A week that fails leaves the others alone.
func (s *Scheduler) Once(ctx context.Context) {
	for _, period := range s.weeks(ctx) {
		err := guard.Call(ctx, s.Logger, "publish the report of "+period.Key(), func() error {
			return s.Publisher.Publish(ctx, period, func(ctx context.Context) (built Report, err error) {
				err = guard.Call(ctx, s.Logger, "build the report of "+period.Key(), func() (err error) {
					built, err = Build(ctx, s.Options, period)
					return err
				})
				return built, err
			})
		})
		if err != nil {
			s.Logger.ErrorContext(ctx, "report not published", "week", period.Key(), "error", err)
		}
	}
}

func (s *Scheduler) weeks(ctx context.Context) []Period {
	due := DueWeek(s.Options.Now(), s.Hour)
	firstPoll := s.firstPoll(ctx, due)
	if firstPoll == nil || !firstPoll.Before(due.End) {
		return nil
	}
	weeks := []Period{due}
	for range catchUpWeeks {
		previous := weeks[0].Previous()
		if !firstPoll.Before(previous.End) {
			break
		}
		weeks = slices.Insert(weeks, 0, previous)
	}
	return weeks
}

func (s *Scheduler) firstPoll(ctx context.Context, period Period) *time.Time {
	var first *time.Time
	for _, repository := range s.Options.Repositories {
		polls, err := s.Options.Source.PollHealth(ctx, repository, period.Start, period.End)
		if err != nil {
			s.Logger.ErrorContext(ctx, "first poll not read", "repository", repository, "error", err)
			return nil
		}
		if polls.FirstPollAt != nil && (first == nil || polls.FirstPollAt.Before(*first)) {
			first = polls.FirstPollAt
		}
	}
	return first
}
