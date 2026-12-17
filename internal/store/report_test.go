package store_test

import (
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

var monday = time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)

const imageFacts = `{"updates":[{"datasource":"docker","package":"web"},{"datasource":"go","package":"example.com/lib"},{"datasource":"npm","package":"left-pad"}],
	"advisories":{"updates":[{"update":{"datasource":"docker","package":"web"},"fixed":[{"id":"GHSA-1","severity":"high","package":"web","url":"https://advisories.example/1"}],"lost":["a","b"],"not_judged":["c"]},
	{"update":{"datasource":"go","package":"example.com/lib"},"unscanned":"no data"}]}}`

func seedPull(t *testing.T, pool *pgxpool.Pool, number int, firstSeen time.Time, closedAt *time.Time) {
	t.Helper()
	_, err := pool.Exec(t.Context(), `
		INSERT INTO pull_requests (repository, number, title, url, author_id, author_login, open, first_seen_at, closed_at)
		VALUES ($1, $2, $3, $4, 1, 'bot', $5, $6, $7)`,
		repository, number, "Update "+strconv.Itoa(number), "https://github.example/acme/shop/pull/"+strconv.Itoa(number), closedAt == nil, firstSeen, closedAt)
	if err != nil {
		t.Fatal(err)
	}
}

func seedDecision(t *testing.T, pool *pgxpool.Pool, number int, recorded time.Time, outcome, fingerprint, factsJSON string) {
	t.Helper()
	_, err := pool.Exec(t.Context(), `
		INSERT INTO decisions (recorded_at, repository, number, head_sha, base_branch, outcome, code_outcome, reasons, facts, policy_version, peephole_version, fingerprint)
		VALUES ($1, $2, $3, 'aaaa', 'main', $4, $4, '[{"code":"soaking","outcome":"hold","detail":"two days"}]', $5::jsonb, 'p', 'v', $6)`,
		recorded, repository, number, outcome, factsJSON, fingerprint)
	if err != nil {
		t.Fatal(err)
	}
}

func openedDatabase(t *testing.T) (*store.Store, *pgxpool.Pool) {
	t.Helper()
	database, databaseURL := storetest.OpenWithURL(t)
	return database, storetest.Pool(t, databaseURL)
}

func TestOpenAtReadsTheNewestDecisionBeforeTheInstant(t *testing.T) {
	t.Parallel()

	database, pool := openedDatabase(t)
	seedPull(t, pool, 1, monday.Add(-72*time.Hour), nil)
	seedDecision(t, pool, 1, monday.Add(-48*time.Hour), "hold", "a", `{}`)
	seedDecision(t, pool, 1, monday.Add(-time.Hour), "needs-person", "b", imageFacts)
	seedDecision(t, pool, 1, monday, "merge", "c", `{}`)
	seedPull(t, pool, 2, monday.Add(-72*time.Hour), nil)
	closedBefore := monday.Add(-time.Hour)
	seedPull(t, pool, 3, monday.Add(-72*time.Hour), &closedBefore)
	seedDecision(t, pool, 3, monday.Add(-2*time.Hour), "hold", "d", `{}`)
	closedAfter := monday.Add(time.Hour)
	seedPull(t, pool, 4, monday.Add(-72*time.Hour), &closedAfter)
	seedDecision(t, pool, 4, monday.Add(-2*time.Hour), "hold", "e", `{}`)
	seedPull(t, pool, 5, monday.Add(time.Hour), nil)
	seedDecision(t, pool, 5, monday.Add(2*time.Hour), "hold", "f", `{}`)

	open, err := database.OpenAt(t.Context(), monday)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 2 || open[0].Number != 1 || open[1].Number != 4 {
		t.Fatalf("open = %+v", open)
	}
	first := open[0]
	if first.Outcome != policy.NeedsPerson || len(first.Scans) != 2 || !first.Scans[0].Scanned || len(first.Scans[0].Fixed) != 1 || first.Scans[0].Fixed[0].ID != "GHSA-1" || first.Scans[0].Lost != 2 || first.Scans[0].NotJudged != 1 || first.Scans[1].Scanned || first.Scans[1].Unscanned != "no data" ||
		len(first.Reasons) != 1 || first.Reasons[0].Code != policy.Soaking || first.ClosedAt != nil || first.Title == "" || first.HeadSHA != "aaaa" || first.BaseBranch != "main" {
		t.Errorf("first = %+v", first)
	}
	if len(open[1].Scans) != 0 || open[1].ClosedAt == nil {
		t.Errorf("second = %+v", open[1])
	}
	later, err := database.OpenAt(t.Context(), monday.Add(7*24*time.Hour))
	if err != nil || len(later) != 2 || later[1].Number != 5 {
		t.Errorf("later = %+v, %v", later, err)
	}
}

func TestClosedBetweenUsesTheDecisionBeforeTheClosing(t *testing.T) {
	t.Parallel()

	database, pool := openedDatabase(t)
	closedInside := monday.Add(24 * time.Hour)
	seedPull(t, pool, 1, monday.Add(-72*time.Hour), &closedInside)
	seedDecision(t, pool, 1, monday.Add(-time.Hour), "hold", "a", `{}`)
	seedDecision(t, pool, 1, monday.Add(48*time.Hour), "merge", "b", `{}`)
	closedAtStart := monday
	seedPull(t, pool, 2, monday.Add(-72*time.Hour), &closedAtStart)
	seedDecision(t, pool, 2, monday.Add(-time.Hour), "hold", "c", `{}`)
	closedAtEnd := monday.Add(7 * 24 * time.Hour)
	seedPull(t, pool, 3, monday.Add(-72*time.Hour), &closedAtEnd)
	seedDecision(t, pool, 3, monday.Add(-time.Hour), "hold", "d", `{}`)

	closed, err := database.ClosedBetween(t.Context(), monday, monday.Add(7*24*time.Hour))
	if err != nil || len(closed) != 2 || closed[0].Number != 1 || closed[0].Outcome != policy.Hold || closed[1].Number != 2 {
		t.Errorf("closed = %+v, %v", closed, err)
	}
}

func TestDecisionActivityCountsOnlyDecisionsThatDifferedFromTheOneBefore(t *testing.T) {
	t.Parallel()

	database, pool := openedDatabase(t)
	week := 7 * 24 * time.Hour
	seedPull(t, pool, 1, monday.Add(-72*time.Hour), nil)
	seedDecision(t, pool, 1, monday.Add(-time.Hour), "merge", "approved", `{}`)
	for hour := range 50 {
		seedDecision(t, pool, 1, monday.Add(time.Duration(hour)*time.Hour), "merge", "approved", `{}`)
	}
	seedPull(t, pool, 2, monday.Add(-72*time.Hour), nil)
	seedDecision(t, pool, 2, monday.Add(-time.Hour), "hold", "a", `{}`)
	for index, fingerprint := range []string{"b", "a", "b"} {
		seedDecision(t, pool, 2, monday.Add(time.Duration(index+1)*time.Hour), "hold", fingerprint, `{}`)
	}
	seedPull(t, pool, 4, monday.Add(time.Hour), nil)
	seedDecision(t, pool, 4, monday.Add(2*time.Hour), "hold", "first", `{}`)
	seedDecision(t, pool, 4, monday.Add(3*time.Hour), "hold", "first", `{}`)
	seedDecision(t, pool, 4, monday.Add(week), "merge", "after the week", `{}`)
	if _, err := pool.Exec(t.Context(), `
		INSERT INTO decisions (recorded_at, repository, number, head_sha, base_branch, outcome, code_outcome, reasons, facts, policy_version, peephole_version, fingerprint)
		VALUES ($1, 'gone/away', 9, 'a', 'main', 'hold', 'hold', '[]', '{}', 'p', 'v', 'unwatched')`, monday.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	activity, err := database.DecisionActivity(t.Context(), []string{repository}, monday, monday.Add(week))
	if err != nil || activity.Changes != 4 || activity.PullRequests != 2 {
		t.Errorf("activity = %+v, %v", activity, err)
	}
	none, err := database.DecisionActivity(t.Context(), nil, monday, monday.Add(week))
	if err != nil || none.Changes != 0 {
		t.Errorf("without repositories: %+v, %v", none, err)
	}
}

func TestClosingAndReopeningAPullRequestIsRemembered(t *testing.T) {
	t.Parallel()

	database, pool := openedDatabase(t)
	lease := acquire(t, database)
	if _, err := database.SaveSnapshot(t.Context(), lease, snapshot(7, "aaaa")); err != nil {
		t.Fatal(err)
	}
	closedAt := func() *time.Time {
		var moment *time.Time
		if err := pool.QueryRow(t.Context(), `SELECT closed_at FROM pull_requests WHERE number = 7`).Scan(&moment); err != nil {
			t.Fatal(err)
		}
		return moment
	}
	if closedAt() != nil {
		t.Error("an open pull request has no closing time")
	}
	before := time.Now().Add(-time.Second)
	if err := database.CloseMissing(t.Context(), lease, repository, nil); err != nil {
		t.Fatal(err)
	}
	if moment := closedAt(); moment == nil || moment.Before(before) {
		t.Errorf("closed at %v", moment)
	}
	if _, err := database.SaveSnapshot(t.Context(), lease, snapshot(7, "aaaa")); err != nil {
		t.Fatal(err)
	}
	if closedAt() != nil {
		t.Error("a reopened pull request is open again")
	}
}

func TestPollsAreCountedInUTCHoursWhateverTheSessionZone(t *testing.T) {
	t.Parallel()

	databaseURL := storetest.DatabaseURL(t) + "&timezone=Asia/Kolkata"
	database, err := store.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(database.Close)
	if _, err := database.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	polls := []struct {
		at      time.Time
		outcome string
	}{
		{monday.Add(10 * time.Minute), store.PollOK},
		{monday.Add(20 * time.Minute), "timeout"},
		{monday.Add(30 * time.Minute), store.PollOK},
		{monday.Add(-20 * time.Minute), store.PollOK},
		{monday.Add(25 * time.Hour), "rate limited"},
		{monday.Add(26 * time.Hour), "timeout\x00"},
		{monday.Add(8 * 24 * time.Hour), store.PollOK},
	}
	for _, poll := range polls {
		if err := database.RecordPoll(t.Context(), repository, poll.at, poll.outcome); err != nil {
			t.Fatal(err)
		}
	}
	health, err := database.PollHealth(t.Context(), repository, monday, monday.Add(7*24*time.Hour))
	if err != nil || health.Successes != 2 || health.HoursWithSuccess != 1 || health.Failures["timeout"] != 1 && health.Failures["timeout�"] != 1 ||
		health.Failures["rate limited"] != 1 || len(health.Failures) != 3 {
		t.Errorf("health = %+v, %v", health, err)
	}
	if health.FirstPollAt == nil || !health.FirstPollAt.Equal(monday.Add(-time.Hour)) || health.LastSuccessAt == nil || !health.LastSuccessAt.Equal(monday.Add(8*24*time.Hour)) {
		t.Errorf("first %v, last %v", health.FirstPollAt, health.LastSuccessAt)
	}
	unseen, err := database.PollHealth(t.Context(), "acme/other", monday, monday.Add(7*24*time.Hour))
	if err != nil || unseen.FirstPollAt != nil || unseen.LastSuccessAt != nil || unseen.Successes != 0 || len(unseen.Failures) != 0 {
		t.Errorf("unseen = %+v, %v", unseen, err)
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
	if _, err := database.OpenAt(ctx, time.Now()); err == nil {
		t.Error("OpenAt")
	}
	if _, err := database.ClosedBetween(ctx, time.Now(), time.Now()); err == nil {
		t.Error("ClosedBetween")
	}
	if _, err := database.DecisionActivity(ctx, nil, time.Now(), time.Now()); err == nil {
		t.Error("DecisionActivity")
	}
	if err := database.RecordPoll(ctx, repository, time.Now(), store.PollOK); err == nil {
		t.Error("RecordPoll")
	}
	if _, err := database.PollHealth(ctx, repository, time.Now(), time.Now()); err == nil {
		t.Error("PollHealth")
	}
	if _, err := database.Held(ctx, "x"); err == nil {
		t.Error("Held")
	}
}

func TestRowsWithNullUpdatesAreReadable(t *testing.T) {
	t.Parallel()

	database, pool := openedDatabase(t)
	seedPull(t, pool, 1, monday.Add(-72*time.Hour), nil)
	seedDecision(t, pool, 1, monday.Add(-time.Hour), "needs-person", "a", `{"updates":null,"advisories":null}`)
	seedPull(t, pool, 2, monday.Add(-72*time.Hour), nil)
	seedDecision(t, pool, 2, monday.Add(-time.Hour), "needs-person", "b", `{}`)
	open, err := database.OpenAt(t.Context(), monday)
	if err != nil || len(open) != 2 || len(open[0].Scans) != 0 || len(open[1].Scans) != 0 {
		t.Errorf("open = %+v, %v", open, err)
	}
}

func TestPollHealthCountsHoursAndTheLongestGap(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	for _, hour := range []int{0, 1, 2, 8, 9, 20} {
		if err := database.RecordPoll(t.Context(), repository, monday.Add(time.Duration(hour)*time.Hour+10*time.Minute), store.PollOK); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.RecordPoll(t.Context(), repository, monday.Add(14*time.Hour), "timeout"); err != nil {
		t.Fatal(err)
	}
	health, err := database.PollHealth(t.Context(), repository, monday, monday.Add(24*time.Hour))
	if err != nil || health.WindowHours != 24 || health.HoursWithSuccess != 6 || health.LongestGapHours != 10 {
		t.Errorf("health = %+v, %v", health, err)
	}
	partial, err := database.PollHealth(t.Context(), repository, monday, monday.Add(5*time.Hour+30*time.Minute))
	if err != nil || partial.WindowHours != 6 || partial.HoursWithSuccess != 3 || partial.LongestGapHours != 3 {
		t.Errorf("partial = %+v, %v", partial, err)
	}
	later, err := database.PollHealth(t.Context(), repository, monday.Add(-48*time.Hour), monday.Add(24*time.Hour))
	if err != nil || later.WindowHours != 24 || later.LongestGapHours != 10 {
		t.Errorf("the window starts at the first poll: %+v, %v", later, err)
	}
	before, err := database.PollHealth(t.Context(), repository, monday.Add(-48*time.Hour), monday.Add(-24*time.Hour))
	if err != nil || before.WindowHours != 0 || before.HoursWithSuccess != 0 || before.LongestGapHours != 0 {
		t.Errorf("before the first poll: %+v, %v", before, err)
	}
}
