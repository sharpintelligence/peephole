package store_test

import (
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func TestLatestDecisionsAndDecisionsBetween(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	lease := acquire(t, database)
	first := snapshot(7, "aaaa")
	first.Advisories = nil
	other := decision("aaaa", policy.Reason{Code: policy.Soaking, Outcome: policy.Hold, Detail: "x\x00y"})
	if _, _, err := database.Record(t.Context(), lease, other, first, build); err != nil {
		t.Fatal(err)
	}
	second := decision("bbbb")
	second.Outcome = policy.Merge
	if _, _, err := database.Record(t.Context(), lease, second, snapshot(7, "bbbb"), build); err != nil {
		t.Fatal(err)
	}
	elsewhere := decision("cccc")
	elsewhere.Subject.Number = 8
	if _, _, err := database.Record(t.Context(), lease, elsewhere, snapshot(8, "cccc"), build); err != nil {
		t.Fatal(err)
	}

	future := time.Now().Add(time.Hour)
	latest, err := database.LatestDecisions(t.Context(), future)
	if err != nil || len(latest) != 2 || latest[0].Number != 7 || latest[0].HeadSHA != "bbbb" || latest[0].Outcome != policy.Merge || latest[1].Number != 8 {
		t.Fatalf("latest = %+v, %v", latest, err)
	}
	if latest[0].Snapshot.Title != "Update web" {
		t.Errorf("facts = %+v", latest[0].Snapshot)
	}
	none, err := database.LatestDecisions(t.Context(), time.Now().Add(-time.Hour))
	if err != nil || len(none) != 0 {
		t.Errorf("before anything: %+v, %v", none, err)
	}
	between, err := database.DecisionsBetween(t.Context(), time.Now().Add(-time.Hour), future)
	if err != nil || len(between) != 3 || between[0].HeadSHA != "aaaa" || len(between[0].Reasons) != 1 || between[0].Reasons[0].Code != policy.Soaking {
		t.Fatalf("between = %+v, %v", between, err)
	}
	if empty, err := database.DecisionsBetween(t.Context(), future, future.Add(time.Hour)); err != nil || len(empty) != 0 {
		t.Errorf("later: %+v, %v", empty, err)
	}
}

func TestPullRequestsListsWhatWasSeen(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	lease := acquire(t, database)
	if _, err := database.SaveSnapshot(t.Context(), lease, snapshot(7, "aaaa")); err != nil {
		t.Fatal(err)
	}
	if err := database.CloseMissing(t.Context(), lease, repository, nil); err != nil {
		t.Fatal(err)
	}
	pulls, err := database.PullRequests(t.Context())
	if err != nil || len(pulls) != 1 || pulls[0].Number != 7 || pulls[0].Open || pulls[0].Title != "Update web" || pulls[0].FirstSeenAt.IsZero() {
		t.Errorf("pulls = %+v, %v", pulls, err)
	}
}

func TestPollHealthCountsPollsPerHour(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	hour := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	for _, poll := range []struct {
		at      time.Time
		failure string
	}{
		{hour.Add(5 * time.Minute), ""},
		{hour.Add(10 * time.Minute), "first failure"},
		{hour.Add(15 * time.Minute), ""},
		{hour.Add(20 * time.Minute), "second failure\x00"},
		{hour.Add(25 * time.Minute), ""},
		{hour.Add(26 * time.Hour), ""},
	} {
		if err := database.RecordPoll(t.Context(), repository, poll.at, poll.failure); err != nil {
			t.Fatal(err)
		}
	}
	health, err := database.PollHealth(t.Context(), repository, hour, hour.Add(24*time.Hour))
	if err != nil || health.Successes != 3 || health.Failures != 2 || health.LastFailure != "second failure�" || health.LastSuccessAt == nil ||
		!health.LastSuccessAt.Equal(hour.Add(26*time.Hour)) || health.LastFailureAt == nil || !health.LastFailureAt.Equal(hour.Add(20*time.Minute)) {
		t.Errorf("health = %+v, %v", health, err)
	}
	unseen, err := database.PollHealth(t.Context(), "acme/other", hour, hour.Add(24*time.Hour))
	if err != nil || unseen.LastSuccessAt != nil || unseen.Successes != 0 || unseen.LastFailure != "" {
		t.Errorf("unseen = %+v, %v", unseen, err)
	}
	quiet, err := database.PollHealth(t.Context(), repository, hour.Add(48*time.Hour), hour.Add(72*time.Hour))
	if err != nil || quiet.Successes != 0 || quiet.LastSuccessAt == nil || quiet.LastFailure != "" {
		t.Errorf("quiet = %+v, %v", quiet, err)
	}
}

func TestHeldSaysWhetherALeaseIsAlive(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	if held, err := database.Held(t.Context(), "claim"); err != nil || held {
		t.Errorf("unclaimed: %v, %v", held, err)
	}
	lease, _, err := database.Acquire(t.Context(), "claim", "me", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if held, err := database.Held(t.Context(), "claim"); err != nil || !held {
		t.Errorf("claimed: %v, %v", held, err)
	}
	if err := database.Release(t.Context(), lease); err != nil {
		t.Fatal(err)
	}
	if held, _ := database.Held(t.Context(), "claim"); held {
		t.Error("released")
	}
	if _, _, err := database.Acquire(t.Context(), "claim", "me", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if held, _ := database.Held(t.Context(), "claim"); held {
		t.Error("expired")
	}
}

func TestReportQueriesFailWithoutADatabase(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	database.Close()
	ctx := t.Context()
	if _, err := database.LatestDecisions(ctx, time.Now()); err == nil {
		t.Error("LatestDecisions")
	}
	if _, err := database.DecisionsBetween(ctx, time.Now(), time.Now()); err == nil {
		t.Error("DecisionsBetween")
	}
	if _, err := database.PullRequests(ctx); err == nil {
		t.Error("PullRequests")
	}
	if err := database.RecordPoll(ctx, repository, time.Now(), ""); err == nil {
		t.Error("RecordPoll")
	}
	if _, err := database.PollHealth(ctx, repository, time.Now(), time.Now()); err == nil {
		t.Error("PollHealth")
	}
	if _, err := database.Held(ctx, "x"); err == nil {
		t.Error("Held")
	}
}
