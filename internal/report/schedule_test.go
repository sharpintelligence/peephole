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

func scheduler(database report.Claims, issues report.Issues, source report.Source, now time.Time) *report.Scheduler {
	logger := slog.New(slog.DiscardHandler)
	opts := options(source, nil)
	opts.Now = func() time.Time { return now }
	publisher := &report.Publisher{Claims: database, Issues: issues, IssueRepository: issueRepository, Owner: "me", Logger: logger}
	opts.Delivery = publisher
	return &report.Scheduler{Hour: 7, Options: opts, Logger: logger, Publisher: publisher}
}

func TestSchedulerPublishesTheDueWeekOnce(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues := &fakeIssues{}
	source := provenSource()
	polls := healthyPolls()
	polls.FirstPollAt = ptr(at(2026, time.December, 15, 0))
	source.polls = map[string]store.PollHealth{shop: polls}
	run := scheduler(database, issues, source, publishedAt)
	run.Once(t.Context())
	run.Once(t.Context())
	if issues.count() != 1 || issues.created[0] != "peephole weekly report 2026-W51" {
		t.Errorf("created = %v", issues.created)
	}
}

func TestAMissedWeekIsCaughtUpOldestFirst(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues := &fakeIssues{}
	source := provenSource()
	polls := healthyPolls()
	polls.FirstPollAt = ptr(at(2026, time.December, 10, 12))
	source.polls = map[string]store.PollHealth{shop: polls}
	scheduler(database, issues, source, at(2026, time.December, 14, 8)).Once(t.Context())
	if len(issues.created) != 1 || issues.created[0] != "peephole weekly report 2026-W50" {
		t.Fatalf("created = %v", issues.created)
	}
	scheduler(database, issues, source, at(2026, time.December, 29, 8)).Once(t.Context())
	want := []string{"peephole weekly report 2026-W50", "peephole weekly report 2026-W51", "peephole weekly report 2026-W52"}
	if len(issues.created) != len(want) {
		t.Fatalf("created = %v", issues.created)
	}
	for index, title := range want {
		if issues.created[index] != title {
			t.Errorf("created[%d] = %s, want %s", index, issues.created[index], title)
		}
	}
}

func TestWeeksBeforeTheFirstPollAreNotMadeUp(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues := &fakeIssues{}
	source := provenSource()
	polls := healthyPolls()
	polls.FirstPollAt = ptr(at(2026, time.December, 20, 0))
	source.polls = map[string]store.PollHealth{shop: polls}
	scheduler(database, issues, source, publishedAt).Once(t.Context())
	if len(issues.created) != 1 || issues.created[0] != "peephole weekly report 2026-W51" {
		t.Errorf("created = %v", issues.created)
	}
	scheduler(database, issues, fakeSource{err: context.DeadlineExceeded}, at(2026, time.December, 28, 8)).Once(t.Context())
	scheduler(database, issues, fakeSource{}, at(2026, time.December, 28, 8)).Once(t.Context())
	if len(issues.created) != 1 {
		t.Errorf("without a first poll only the due week is tried, and it fails to build: %v", issues.created)
	}
}

func TestSchedulerKeepsRunningAfterAFailure(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	var asked atomic.Int32
	run := scheduler(countingClaims{database, &asked}, &fakeIssues{}, fakeSource{err: context.DeadlineExceeded}, publishedAt)
	run.Tick = time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		run.Run(ctx)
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
	run := scheduler(nil, nil, provenSource(), publishedAt)
	run.Publisher = &report.Publisher{Logger: slog.New(slog.DiscardHandler)}
	run.Run(ctx)
}
