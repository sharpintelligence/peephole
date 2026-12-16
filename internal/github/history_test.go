package github_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
)

func TestPullEventsAndBranchHistoryReadEveryPage(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{
		"/repos/acme/shop/issues/7/events":   `2|[{"event":"renamed","created_at":"2026-05-01T00:00:00Z","rename":{"from":"Old title"}}]`,
		"/repos/acme/shop/issues/7/events#2": `[{"event":"base_ref_changed","created_at":"2026-05-02T00:00:00Z"}]`,
		"/repos/acme/shop/activity":          `2|[{"activity_type":"branch_creation","after":"b"}]`,
		"/repos/acme/shop/activity#2":        `[{"actor":{"id":5,"login":"x"},"activity_type":"branch_creation","after":"a"}]`,
	})
	events, err := client.PullEvents(t.Context(), repository, 7)
	if err != nil || len(events) != 2 || events[0].Name != github.EventRenamed || events[0].OldTitle != "Old title" || events[1].Name != github.EventBaseChanged {
		t.Errorf("events = %+v, %v", events, err)
	}
	pushes, err := client.BranchHistory(t.Context(), repository, "update/x")
	if err != nil || len(pushes) != 2 || pushes[1].Actor.ID != 5 || pushes[0].Action != github.BranchCreated {
		t.Errorf("pushes = %+v, %v", pushes, err)
	}
}

func TestReleasesBeforeLooksPastNewerOnes(t *testing.T) {
	t.Parallel()

	entry := func(tag, published string) string {
		return fmt.Sprintf(`{"tag_name":%q,"published_at":%q}`, tag, published)
	}
	many := strings.Repeat(entry("v1", "2026-01-01T00:00:00Z")+",", github.ReleasesListed)
	client := newClient(t, routes{
		"/repos/acme/tool/releases":   "2|[" + entry("v3", "2026-06-01T00:00:00Z") + `,{"tag_name":"draft","draft":true,"published_at":"2026-01-01T00:00:00Z"}]`,
		"/repos/acme/tool/releases#2": "3|[" + entry("v2", "2026-02-01T00:00:00Z") + "]",
		"/repos/acme/tool/releases#3": "4|[" + many + entry("v0", "2025-01-01T00:00:00Z") + "]",
	})
	releases, err := client.ReleasesBefore(t.Context(), repository, "acme/tool", now)
	if err != nil || len(releases) != github.ReleasesListed || releases[0].Tag != "v2" {
		t.Errorf("%d releases, %v", len(releases), err)
	}
}

func TestTimedChecksKnowWhenTheyRan(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{
		"/repos/acme/shop/commits/" + head + "/check-runs": `{"total_count":1,"check_runs":[{"name":"test","status":"completed","conclusion":"success","started_at":"2026-05-01T00:00:00Z","completed_at":"2026-05-01T00:05:00Z"}]}`,
		"/repos/acme/shop/commits/" + head + "/status":     `{"total_count":1,"statuses":[{"context":"ci","state":"success","created_at":"2026-05-02T00:00:00Z"}]}`,
		"/repos/acme/shop/actions/runs":                    `{"total_count":1,"workflow_runs":[{"name":"CI","status":"completed","conclusion":"success","run_started_at":"2026-05-03T00:00:00Z","updated_at":"2026-05-03T00:05:00Z"}]}`,
	})
	checks, err := client.TimedChecks(t.Context(), repository, head)
	if err != nil || len(checks) != 3 {
		t.Fatalf("checks = %+v, %v", checks, err)
	}
	for index, want := range []struct{ started, finished string }{
		{"2026-05-01T00:00:00Z", "2026-05-01T00:05:00Z"}, {"2026-05-02T00:00:00Z", "2026-05-02T00:00:00Z"}, {"2026-05-03T00:00:00Z", "2026-05-03T00:05:00Z"},
	} {
		if check := checks[index]; check.StartedAt.Format(time.RFC3339) != want.started || check.FinishedAt.Format(time.RFC3339) != want.finished {
			t.Errorf("%+v, want %+v", check, want)
		}
	}
}

func TestHistoryErrorsAreReported(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{})
	_, eventsErr := client.PullEvents(t.Context(), repository, 7)
	_, historyErr := client.BranchHistory(t.Context(), repository, "x")
	_, releasesErr := client.ReleasesBefore(t.Context(), repository, "acme/tool", now)
	for _, err := range []error{eventsErr, historyErr, releasesErr} {
		if !errors.Is(err, github.ErrNotFound) {
			t.Errorf("error = %v", err)
		}
	}
}
