package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const laterMigration = "CREATE TABLE later (id integer)"

// upgrade migrates the database with a later build, which keeps running.
func upgrade(t *testing.T, databaseURL string) *store.Store {
	t.Helper()
	later, err := store.OpenLater(t.Context(), databaseURL, laterMigration)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(later.Close)
	if applied, err := later.Migrate(t.Context()); err != nil || len(applied) != 1 {
		t.Fatalf("applied %v, %v", applied, err)
	}
	return later
}

func openDesk(t *testing.T) (desk, string) {
	t.Helper()
	database, databaseURL := storetest.OpenWithURL(t)
	storetest.Offer(t, database, storetest.Snapshot(7))
	token, _, err := database.CreateRunnerToken(t.Context(), "runner")
	if err != nil {
		t.Fatal(err)
	}
	return desk{database: database, pool: storetest.Pool(t, databaseURL), runner: token.ID}, databaseURL
}

// rows says how often each table was written to.
func rows(t *testing.T, pool *pgxpool.Pool) (written int) {
	t.Helper()
	const count = `SELECT coalesce(sum((xpath('/row/n/text()', query_to_xml(format(
		'SELECT count(*) + coalesce(sum(hashtext(x::text)::bigint), 0) AS n FROM %I x', tablename), false, true, '')))[1]::text::bigint), 0)
		FROM pg_tables WHERE schemaname = current_schema()`
	if err := pool.QueryRow(t.Context(), count).Scan(&written); err != nil {
		t.Fatal(err)
	}
	return written
}

func TestAnOldReplicaWritesNothingAfterAnUpgrade(t *testing.T) {
	t.Parallel()

	d, databaseURL := openDesk(t)
	old, lease, snapshot := d.database, storetest.Lease(t, d.database), storetest.Snapshot(7)
	open, held := d.offers(t)[0], d.claim(t)
	later := upgrade(t, databaseURL)
	before := rows(t, d.pool)
	for name, write := range map[string]func(ctx context.Context) error{
		"decision": func(ctx context.Context) error {
			_, _, err := old.Record(ctx, lease, decision("a"), snapshot, build)
			return err
		},
		"claim": func(ctx context.Context) error { _, err := old.Claim(ctx, d.runner, open.ID, limits); return err },
		"verdict": func(ctx context.Context) error {
			report := review.Report{HeadSHA: storetest.Head, Recommendation: review.Approve, Model: "test"}
			_, err := old.SubmitVerdict(ctx, held.VerdictToken, held.ReviewID, report, store.LiveHead{HeadSHA: storetest.Head, BaseBranch: "main", Open: true}, time.Hour)
			return err
		},
		"hold of a reviewer": func(ctx context.Context) error {
			report := review.Report{HeadSHA: storetest.Head, Recommendation: review.Hold, Model: "test"}
			_, err := old.SubmitVerdict(ctx, held.VerdictToken, held.ReviewID, report, store.LiveHead{}, time.Hour)
			return err
		},
		"submission": func(ctx context.Context) error { return old.CountSubmission(ctx, held.VerdictToken) },
		"offer": func(ctx context.Context) error {
			_, err := old.SetOffered(ctx, lease, snapshot.Subject, true)
			return err
		},
		"snapshot":     func(ctx context.Context) error { _, err := old.SaveSnapshot(ctx, lease, snapshot); return err },
		"lease":        func(ctx context.Context) error { _, _, err := old.Acquire(ctx, "x", "y", time.Hour); return err },
		"release":      func(ctx context.Context) error { return old.Release(ctx, lease) },
		"sources":      func(ctx context.Context) error { return old.VoidOtherSources(ctx, "other") },
		"soak ledger":  func(ctx context.Context) error { return old.Observe(ctx, facts.Update{}, facts.Observation{}) },
		"git tag":      func(ctx context.Context) error { return old.RememberTag(ctx, store.TagProof{Repository: "a/b"}) },
		"checksum log": func(ctx context.Context) error { _, err := old.SaveLogHead(ctx, "x", nil, []byte("y")); return err },
		"poll":         func(ctx context.Context) error { return old.RecordPoll(ctx, "a/b", time.Now(), store.PollOK) },
		"token":        func(ctx context.Context) error { _, _, err := old.CreateRunnerToken(ctx, "other"); return err },
		"revocation":   func(ctx context.Context) error { return old.RevokeToken(ctx, d.runner) },
		"wanted scan":  func(ctx context.Context) error { _, err := old.WantScan(ctx, imagescan.Target{Image: "x"}); return err },
		"scan":         func(ctx context.Context) error { _, _, err := old.ClaimScan(ctx, time.Hour); return err },
		"scan result":  func(ctx context.Context) error { _, err := old.FinishScan(ctx, imagescan.Result{}); return err },
	} {
		if err := write(t.Context()); !errors.Is(err, store.ErrNewerSchema) || !refusedWith(err, review.Outdated) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if after := rows(t, d.pool); after != before {
		t.Error("the old replica changed the database")
	}
	if _, _, err := later.Record(t.Context(), lease, decision("a"), snapshot, build); err != nil {
		t.Errorf("the later build cannot go on: %v", err)
	}
}

// waitForLock returns once someone has the lock of the migrations in this
// mode, or waits for it.
func waitForLock(t *testing.T, pool *pgxpool.Pool, mode string, granted bool) {
	t.Helper()
	for found := false; !found; time.Sleep(time.Millisecond) {
		if err := pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND mode = $1 AND granted = $2
			AND objid = (hashtext('peephole-migrations' || current_schema())::bigint & 4294967295)::oid)`, mode, granted).Scan(&found); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAWriteWaitsForTheMigrationThatRuns(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	lease, pool := acquire(t, database), storetest.Pool(t, databaseURL)
	migration, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = migration.Rollback(context.WithoutCancel(t.Context())) }()
	for _, statement := range []string{
		`SELECT pg_advisory_xact_lock(hashtext('peephole-migrations' || current_schema()))`,
		`INSERT INTO schema_migrations (number, name) VALUES (999, 'later')`,
	} {
		if _, err := migration.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	written := make(chan error, 1)
	go func() {
		_, _, err := database.Record(t.Context(), lease, decision("a"), snapshot(7, "a"), build)
		written <- err
	}()
	waitForLock(t, pool, "ShareLock", false)
	if err := migration.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-written; !errors.Is(err, store.ErrNewerSchema) {
		t.Errorf("error = %v", err)
	}
}

func TestAMigrationWaitsForTheWriteThatRuns(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	lease, pool := acquire(t, database), storetest.Pool(t, databaseURL)
	later, err := store.OpenLater(t.Context(), databaseURL, laterMigration)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(later.Close)
	blocker, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := blocker.Exec(t.Context(), `SELECT 1 FROM leases FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	written, migrated := make(chan error, 1), make(chan error, 1)
	go func() {
		_, _, err := database.Record(t.Context(), lease, decision("a"), snapshot(7, "a"), build)
		written <- err
	}()
	waitForLock(t, pool, "ShareLock", true)
	go func() { _, err := later.Migrate(t.Context()); migrated <- err }()
	waitForLock(t, pool, "ExclusiveLock", false)
	if err := blocker.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(<-written, <-migrated); err != nil {
		t.Error(err)
	}
}

func TestANewerSchemaIsReportedOnce(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	reports := make(chan error, 3)
	database.OnNewerSchema(func(err error) { reports <- err })
	if err := database.Ping(t.Context()); err != nil || len(reports) != 0 {
		t.Fatalf("before: %v, %d reports", err, len(reports))
	}
	upgrade(t, databaseURL)
	for range 2 {
		if err := database.Ping(t.Context()); !errors.Is(err, store.ErrNewerSchema) {
			t.Errorf("ready: %v", err)
		}
	}
	_ = database.Release(t.Context(), store.Lease{})
	if len(reports) != 1 || !errors.Is(<-reports, store.ErrNewerSchema) {
		t.Errorf("%d more reports", len(reports))
	}
}
