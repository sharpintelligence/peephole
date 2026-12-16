package report_test

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/report"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func quietSource() fakeSource {
	return fakeSource{health: map[string]store.PollHealth{shop: {LastSuccessAt: ptr(publishedAt.Add(-time.Minute)), Successes: 5}}}
}

func TestSchedulerPublishesTheDueWeekOnce(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues := &fakeIssues{}
	logger := slog.New(slog.DiscardHandler)
	scheduler := &report.Scheduler{
		Hour: 7, Options: options(quietSource(), nil), Logger: logger,
		Publisher: &report.Publisher{Claims: database, Issues: issues, IssueRepository: issueRepository, Owner: "me", Logger: logger},
	}
	scheduler.Once(t.Context())
	scheduler.Once(t.Context())
	if issues.count() != 1 || issues.created[0] != "peephole weekly report 2026-W51" {
		t.Errorf("created = %v", issues.created)
	}

	early := *scheduler
	early.Options.Now = func() time.Time { return at(2026, time.December, 28, 8) }
	early.Once(t.Context())
	if issues.count() != 2 || issues.created[1] != "peephole weekly report 2026-W52" {
		t.Errorf("created = %v", issues.created)
	}
}

func TestSchedulerLogsAFailureAndKeepsRunning(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	logger := slog.New(slog.DiscardHandler)
	var asked atomic.Int32
	scheduler := &report.Scheduler{
		Hour: 7, Tick: time.Millisecond, Logger: logger, Options: options(fakeSource{err: context.DeadlineExceeded}, nil),
		Publisher: &report.Publisher{Claims: countingClaims{database, &asked}, Issues: &fakeIssues{}, IssueRepository: issueRepository, Owner: "me", Logger: logger},
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		scheduler.Run(ctx)
	}()
	for asked.Load() < 3 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
}

type countingClaims struct {
	*store.Store
	asked *atomic.Int32
}

func (c countingClaims) Held(ctx context.Context, name string) (bool, error) {
	c.asked.Add(1)
	return c.Store.Held(ctx, name)
}

func TestSchedulerUsesItsDefaultTick(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	scheduler := &report.Scheduler{
		Hour: 7, Options: options(quietSource(), nil), Logger: slog.New(slog.DiscardHandler),
		Publisher: &report.Publisher{Logger: slog.New(slog.DiscardHandler)},
	}
	scheduler.Run(ctx)
}
