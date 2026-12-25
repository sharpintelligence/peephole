package report_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/report"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

// poisoned breaks on one week.
type poisoned struct {
	fakeSource
	asked map[string]int
}

func (p poisoned) PollHealth(ctx context.Context, repository string, from, to time.Time) (store.PollHealth, error) {
	p.asked[from.Format(time.DateOnly)]++
	if from.Before(at(2026, time.December, 14, 0)) {
		panic("a week nobody thought of")
	}
	return p.fakeSource.PollHealth(ctx, repository, from, to)
}

func TestABrokenWeekLeavesTheOthers(t *testing.T) {
	t.Parallel()

	source, issues := provenSource(), &fakeIssues{}
	polls := healthyPolls()
	polls.FirstPollAt = ptr(at(2026, time.December, 10, 12))
	source.polls = map[string]store.PollHealth{shop: polls}
	broken := poisoned{source, map[string]int{}}
	schedule := scheduler(storetest.Open(t), issues, broken, at(2026, time.December, 29, 8))
	for range 3 {
		schedule.Once(t.Context())
	}
	if len(issues.created) != 2 || broken.asked["2026-12-07"] != 1 {
		t.Errorf("%d weeks were published, asked for %v", len(issues.created), broken.asked)
	}
}

// panickingIssues breaks while the first report is published.
type panickingIssues struct {
	*fakeIssues
	broken *bool
}

func (p panickingIssues) CreateIssue(ctx context.Context, repository, title, text string) (github.Issue, error) {
	if *p.broken {
		*p.broken = false
		panic("publishing")
	}
	return p.fakeIssues.CreateIssue(ctx, repository, title, text)
}

func TestAWeekThatBreaksWhilePublishedLeavesTheOthers(t *testing.T) {
	t.Parallel()

	source, issues, broken := provenSource(), &fakeIssues{}, true
	polls := healthyPolls()
	polls.FirstPollAt = ptr(at(2026, time.December, 10, 12))
	source.polls = map[string]store.PollHealth{shop: polls}
	scheduler(storetest.Open(t), panickingIssues{issues, &broken}, source, at(2026, time.December, 29, 8)).Once(t.Context())
	if len(issues.created) != 2 {
		t.Errorf("%d weeks were published", len(issues.created))
	}
}

// TestABrokenReportDoesNotEndTheProcess runs a scheduler without a publisher
// for one tick and a half on a simulated clock.
func TestABrokenReportDoesNotEndTheProcess(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const tick = time.Minute
		var log bytes.Buffer
		ctx, cancel := context.WithTimeout(t.Context(), tick+tick/2)
		defer cancel()
		(&report.Scheduler{Logger: slog.New(slog.NewTextHandler(&log, nil)), Tick: tick}).Run(ctx)
		if strings.Count(log.String(), "weekly report") != 2 {
			t.Errorf("log = %s", log.String())
		}
	})
}
