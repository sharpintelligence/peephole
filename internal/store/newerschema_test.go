package store_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/merger"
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
		"submission":          func(ctx context.Context) error { return old.CountSubmission(ctx, held.VerdictToken) },
		"returned submission": func(ctx context.Context) error { return old.ReturnSubmission(ctx, held.VerdictToken) },
		"offer": func(ctx context.Context) error {
			_, err := old.SetOffered(ctx, lease, snapshot.Subject, true)
			return err
		},
		"merge request": func(ctx context.Context) error {
			_, err := old.AuthoriseMerge(ctx, lease, 1, "main", merger.Request{}, nil, 0)
			return err
		},
		"merge answer": func(ctx context.Context) error {
			_, err := old.SaveMergeAnswer(ctx, 1, merger.Answer{State: merger.Merged})
			return err
		},
		"snapshot":    func(ctx context.Context) error { _, err := old.SaveSnapshot(ctx, lease, snapshot); return err },
		"lease":       func(ctx context.Context) error { _, _, err := old.Acquire(ctx, "x", "y", time.Hour); return err },
		"release":     func(ctx context.Context) error { return old.Release(ctx, lease) },
		"sources":     func(ctx context.Context) error { return old.VoidOtherSources(ctx, "other") },
		"soak ledger": func(ctx context.Context) error { return old.Observe(ctx, facts.Update{}, facts.Observation{}) },
		"git tag":     func(ctx context.Context) error { return old.RememberTag(ctx, store.TagProof{Repository: "a/b"}) },
		"newer tags": func(ctx context.Context) error {
			_, err := old.DateTags(ctx, facts.Update{NewVersion: "1"}, []string{"2"}, 0)
			return err
		},
		"checksum log":        func(ctx context.Context) error { _, err := old.SaveLogHead(ctx, "x", nil, []byte("y")); return err },
		"checksum log record": func(ctx context.Context) error { return old.SaveLogFork(ctx, "x", "proof", []byte("y"), "z") },
		"checksum log set aside": func(ctx context.Context) error {
			_, err := old.SetLogHeadAside(ctx, "x", time.Now())
			return err
		},
		"vulnerability database": func(ctx context.Context) error {
			_, err := old.SaveState(ctx, "https://vulnerabilities.example.com", time.Now())
			return err
		},
		"poll":        func(ctx context.Context) error { return old.RecordPoll(ctx, "a/b", time.Now(), store.PollOK) },
		"token":       func(ctx context.Context) error { _, _, err := old.CreateRunnerToken(ctx, "other"); return err },
		"revocation":  func(ctx context.Context) error { return old.RevokeToken(ctx, d.runner) },
		"wanted scan": func(ctx context.Context) error { _, err := old.WantScan(ctx, imagescan.Target{Image: "x"}); return err },
		"scan":        func(ctx context.Context) error { _, _, err := old.ClaimScan(ctx, time.Hour); return err },
		"scan result": func(ctx context.Context) error { _, err := old.FinishScan(ctx, imagescan.Result{}); return err },
	} {
		if err := write(t.Context()); !errors.Is(err, store.ErrNewerSchema) || !refusedWith(err, review.Outdated) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if after := rows(t, d.pool); after != before {
		t.Error("the old replica changed the database")
	}
	if _, _, err := later.Record(t.Context(), storetest.Lease(t, later), decision("a"), snapshot, build); err != nil {
		t.Errorf("the later build cannot go on: %v", err)
	}
}

// TestABuildThatDoesNotKnowPartsWithOtherLinesStops has the last build that
// takes the first part of such a review for all of it.
func TestABuildThatDoesNotKnowPartsWithOtherLinesStops(t *testing.T) {
	t.Parallel()

	const newestMigrationWithoutThem = 10
	d, databaseURL := openDesk(t)
	if _, err := d.pool.Exec(t.Context(), `UPDATE reviews SET material = jsonb_set(material, '{other_lines}', $1)`, []review.Mention{{Path: "a.md", Line: 1, Text: "Do not update web yet."}}); err != nil {
		t.Fatal(err)
	}
	earlier, err := store.OpenEarlier(t.Context(), databaseURL, newestMigrationWithoutThem)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(earlier.Close)
	if _, err := earlier.Claim(t.Context(), d.runner, d.offers(t)[0].ID, limits); !errors.Is(err, store.ErrNewerSchema) {
		t.Fatalf("error = %v", err)
	}
	if assignment := d.claim(t); assignment.Bundle.Parts != 2 {
		t.Errorf("%d parts", assignment.Bundle.Parts)
	}
}

// TestABuildThatDoesNotKnowUnbuiltModulesStops has the last build that takes
// a review without release notes of such a module for one with a gap.
func TestABuildThatDoesNotKnowUnbuiltModulesStops(t *testing.T) {
	t.Parallel()

	const newestMigrationWithoutThem = 13
	d, databaseURL := openDesk(t)
	if _, err := d.pool.Exec(t.Context(), `UPDATE reviews SET material = jsonb_set(material, '{unbuilt}', '[1]')`); err != nil {
		t.Fatal(err)
	}
	earlier, err := store.OpenEarlier(t.Context(), databaseURL, newestMigrationWithoutThem)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(earlier.Close)
	if _, err := earlier.Claim(t.Context(), d.runner, d.offers(t)[0].ID, limits); !errors.Is(err, store.ErrNewerSchema) {
		t.Fatalf("error = %v", err)
	}
	if assignment := d.claim(t); len(assignment.Bundle.Material.Unbuilt) != 1 {
		t.Errorf("unbuilt = %v", assignment.Bundle.Material.Unbuilt)
	}
}

// TestABuildThatKnowsLessAboutHeadingsStops has the last build that accepts any
// shown line of a document as a source, and the last one that repeats only the
// nearest heading in a part.
func TestABuildThatKnowsLessAboutHeadingsStops(t *testing.T) {
	t.Parallel()

	for name, newestMigration := range map[string]int{"takes a heading for proof": 18, "knows no levels": 26} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			d, databaseURL := openDesk(t)
			earlier, err := store.OpenEarlier(t.Context(), databaseURL, newestMigration)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(earlier.Close)
			if _, err := earlier.Claim(t.Context(), d.runner, d.offers(t)[0].ID, limits); !errors.Is(err, store.ErrNewerSchema) {
				t.Fatalf("error = %v", err)
			}
		})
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

// TestAnUpgradeHandsOverTheRepositories has a lease that the old replica can
// no longer give back.
func TestAnUpgradeHandsOverTheRepositories(t *testing.T) {
	t.Parallel()

	old, databaseURL := storetest.OpenWithURL(t)
	const repositoryLease, reportLease = "repository:acme/shop", "report:2026-12-07"
	for _, name := range []string{repositoryLease, reportLease} {
		if _, held, err := old.Acquire(t.Context(), name, "old", time.Hour); err != nil || !held {
			t.Fatalf("%s: %t, %v", name, held, err)
		}
	}
	free := func(replica *store.Store, name string) bool {
		t.Helper()
		_, acquired, err := replica.Acquire(t.Context(), name, "new", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return acquired
	}
	if applied, err := old.Migrate(t.Context()); err != nil || len(applied) != 0 || free(old, repositoryLease) {
		t.Errorf("a start that migrates nothing took the lease away: %v, %v", applied, err)
	}
	later := upgrade(t, databaseURL)
	if !free(later, repositoryLease) || free(later, reportLease) {
		t.Error("want the lease of the repository free and the other one kept")
	}
}

// TestTheMarkOfSourcesStopsTheBuildBefore migrates a database of the build that
// took the source of an image from its name on every GitHub.
func TestTheMarkOfSourcesStopsTheBuildBefore(t *testing.T) {
	t.Parallel()

	const newestMigrationWithoutTheMark = 19
	database, pool := upgradedFrom(t, newestMigrationWithoutTheMark,
		`INSERT INTO leases (name, owner, expires_at) VALUES ('repository:acme/shop', 'old', now() + interval '1 hour')`)
	if _, acquired, err := database.Acquire(t.Context(), "repository:acme/shop", "new", time.Hour); err != nil || !acquired {
		t.Errorf("the build before kept its lease: %v", err)
	}
	var meaning string
	if err := pool.QueryRow(t.Context(), `
		SELECT coalesce(col_description('reviews'::regclass, attnum), '') FROM pg_attribute
		WHERE attrelid = 'reviews'::regclass AND attname = 'sources'`).Scan(&meaning); err != nil || !strings.Contains(meaning, `"not github.com, "`) {
		t.Errorf("reviews.sources means %q, %v", meaning, err)
	}
}

func TestTheMeaningOfAColumnKeepsEveryKind(t *testing.T) {
	t.Parallel()

	_, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	for _, column := range []struct {
		table, name string
		kinds       []string
	}{
		{"heads", "snapshot", []string{"inside", "apart_from", "other_suffix", "tool_input", "locked_files", "inputs-repeat-defaults", "defaults-narrowed"}},
		{"reviews", "material", []string{"other_lines", "unbuilt", "heading", "level", "title", "release_notes with file", "from"}},
		{"git_tag_proofs", "object", []string{"rebuild", "Go module", "package of pypi.org", "changelog file"}},
	} {
		var meaning string
		if err := pool.QueryRow(t.Context(), `
			SELECT coalesce(col_description($1::regclass, attnum), '') FROM pg_attribute
			WHERE attrelid = $1::regclass AND attname = $2`, column.table, column.name).Scan(&meaning); err != nil {
			t.Fatal(err)
		}
		for _, kind := range column.kinds {
			if !strings.Contains(meaning, kind) {
				t.Errorf("%s.%s says nothing about %s: %q", column.table, column.name, kind, meaning)
			}
		}
	}
}

func TestAStartWithoutMigrationsWaitsForNobody(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	hanging, err := storetest.Pool(t, databaseURL).Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hanging.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := hanging.Exec(t.Context(), `SELECT pg_advisory_xact_lock_shared(hashtext('peephole-migrations' || current_schema()))`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if applied, err := database.Migrate(ctx); err != nil || len(applied) != 0 {
		t.Errorf("applied %v, %v", applied, err)
	}
	upgraded := storetest.Pool(t, databaseURL)
	if _, err := upgraded.Exec(t.Context(), `INSERT INTO schema_migrations (number, name) VALUES (999, 'later')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Migrate(ctx); !errors.Is(err, store.ErrNewerSchema) {
		t.Errorf("a start after an upgrade: %v", err)
	}
}

// TestALostProcessHoldsTheLockOnlyForAWhile reads the limit inside a write and
// inside a migration.
func TestALostProcessHoldsTheLockOnlyForAWhile(t *testing.T) {
	t.Parallel()

	const limit, setting = "1min", `current_setting('idle_in_transaction_session_timeout')`
	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	if _, err := pool.Exec(t.Context(), `ALTER TABLE leases ADD COLUMN idle text DEFAULT `+setting); err != nil {
		t.Fatal(err)
	}
	acquire(t, database)
	later, err := store.OpenLater(t.Context(), databaseURL, `CREATE TABLE later AS SELECT `+setting+` AS idle`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(later.Close)
	var before, writing, migrating string
	if err := pool.QueryRow(t.Context(), `SELECT `+setting+`, idle FROM leases`).Scan(&before, &writing); err != nil {
		t.Fatal(err)
	}
	if _, err := later.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(t.Context(), `SELECT idle FROM later`).Scan(&migrating); err != nil || writing != limit || migrating != limit || before == limit {
		t.Errorf("a write has %s, a migration %s, %v", writing, migrating, err)
	}
}

// TestAStartThatWasOvertakenKeepsTheLeases waits for the lock while another
// start applies the same migration and takes a repository.
func TestAStartThatWasOvertakenKeepsTheLeases(t *testing.T) {
	t.Parallel()

	_, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	first, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := first.Exec(t.Context(), `SELECT pg_advisory_xact_lock(hashtext('peephole-migrations' || current_schema()))`); err != nil {
		t.Fatal(err)
	}
	second, err := store.OpenLater(t.Context(), databaseURL, laterMigration)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(second.Close)
	migrated := make(chan error, 1)
	go func() {
		applied, err := second.Migrate(t.Context())
		if len(applied) != 0 {
			err = errors.Join(err, errors.New("the migration ran twice"))
		}
		migrated <- err
	}()
	waitForLock(t, pool, "ExclusiveLock", false)
	sum := sha256.Sum256([]byte(laterMigration))
	if _, err := first.Exec(t.Context(), `INSERT INTO schema_migrations (number, name, checksum) SELECT max(number) + 1, 'later', $1 FROM schema_migrations`, sum[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Exec(t.Context(), `INSERT INTO leases (name, owner, expires_at) VALUES ('repository:acme/shop', 'first', now() + interval '1 hour')`); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(first.Commit(t.Context()), <-migrated); err != nil {
		t.Fatal(err)
	}
	if _, acquired, err := second.Acquire(t.Context(), "repository:acme/shop", "second", time.Hour); err != nil || acquired {
		t.Errorf("the lease of the first was taken: %v", err)
	}
}
