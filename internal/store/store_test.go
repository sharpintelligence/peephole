package store_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const (
	repository = "acme/shop"
	build      = "v0.0.0"
)

func snapshot(number int, head string) facts.Snapshot {
	return facts.Snapshot{
		Subject: facts.Subject{Repository: repository, Number: number, HeadSHA: head, BaseBranch: "main"},
		Title:   "Update web", URL: "https://github.example/7", Author: facts.Account{ID: 1, Login: "bot"}, CollectedAt: time.Now(),
	}
}

func decision(head string, reasons ...policy.Reason) policy.Decision {
	return policy.Decision{Subject: snapshot(7, head).Subject, Outcome: policy.Hold, CodeOutcome: policy.Hold, Reasons: reasons, PolicyVersion: "sha256:p", DecidedAt: time.Now()}
}

func acquire(t *testing.T, database *store.Store) store.Lease {
	t.Helper()
	lease, held, err := database.Acquire(t.Context(), "repository:"+repository, "me", time.Minute)
	if err != nil || !held {
		t.Fatalf("lease: %t, %v", held, err)
	}
	return lease
}

func TestOpenRefusesBadURLs(t *testing.T) {
	t.Parallel()

	if _, err := store.Open(t.Context(), "postgres://user:hunter2@host:notaport/db"); !errors.Is(err, store.ErrInvalidURL) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error = %v", err)
	}
	if _, err := store.Open(t.Context(), "postgres://user@127.0.0.1:1/db"); err == nil {
		t.Error("no error for an unreachable database")
	}
}

func TestMigrateTwiceAndAtOnce(t *testing.T) {
	t.Parallel()

	databaseURL := storetest.DatabaseURL(t)
	database, err := store.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(database.Close)
	var group sync.WaitGroup
	applied := make(chan int, 4)
	for range cap(applied) {
		group.Go(func() {
			names, err := database.Migrate(t.Context())
			if err != nil {
				t.Error(err)
			}
			applied <- len(names)
		})
	}
	group.Wait()
	close(applied)
	total := 0
	for count := range applied {
		total += count
	}
	known, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	if total != len(known) {
		t.Errorf("%d migrations were applied by all processes together, want each of %d once", total, len(known))
	}
	if err := database.Ping(t.Context()); err != nil {
		t.Error(err)
	}
	if _, err := storetest.Pool(t, databaseURL).Exec(t.Context(), `INSERT INTO schema_migrations (number, name) VALUES (999, 'future')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Migrate(t.Context()); !errors.Is(err, store.ErrNewerSchema) {
		t.Errorf("error = %v, want ErrNewerSchema", err)
	}
}

func TestMigrateRecordsAChecksumForEachMigration(t *testing.T) {
	t.Parallel()

	_, databaseURL := storetest.OpenWithURL(t)
	known, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	var recorded, distinct int
	if err := storetest.Pool(t, databaseURL).QueryRow(t.Context(), `SELECT count(checksum), count(DISTINCT checksum) FROM schema_migrations WHERE length(checksum) = 32`).Scan(&recorded, &distinct); err != nil {
		t.Fatal(err)
	}
	if recorded != len(known) || distinct != len(known) {
		t.Errorf("%d checksums, %d distinct, want %d", recorded, distinct, len(known))
	}
}

func TestMigrateRefusesToStartOnAMismatch(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change string
		want   error
		names  string
	}{
		"changed file":           {`UPDATE schema_migrations SET checksum = '\x00'::bytea WHERE number = 1`, store.ErrChangedMigration, "migration 1 (0001_initial.sql)"},
		"missing checksum":       {`UPDATE schema_migrations SET checksum = NULL WHERE number = 2`, store.ErrMissingChecksum, "migration 2 (0002_image_scans.sql)"},
		"number from the future": {`INSERT INTO schema_migrations (number, name, checksum) VALUES (999, 'future', '\x00')`, store.ErrNewerSchema, "migration 999 (future)"},
		"gap in the numbers":     {`DELETE FROM schema_migrations WHERE number = 1`, store.ErrMissingMigration, "migration 1 (0001_initial.sql) is missing"},
		"number below the first": {`INSERT INTO schema_migrations (number, name, checksum) VALUES (0, 'zero', '\x00')`, store.ErrUnknownMigration, "migration 0 (zero)"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			database, databaseURL := storetest.OpenWithURL(t)
			if _, err := storetest.Pool(t, databaseURL).Exec(t.Context(), test.change); err != nil {
				t.Fatal(err)
			}
			applied, err := database.Migrate(t.Context())
			if !errors.Is(err, test.want) || !strings.Contains(err.Error(), test.names) || applied != nil {
				t.Errorf("applied %v, error = %v, want %v naming %q", applied, err, test.want, test.names)
			}
		})
	}
}

func TestMigrateRefusesATableWithoutTheChecksumColumn(t *testing.T) {
	t.Parallel()

	databaseURL := storetest.DatabaseURL(t)
	pool := storetest.Pool(t, databaseURL)
	if _, err := pool.Exec(t.Context(), `CREATE TABLE schema_migrations (number integer PRIMARY KEY, name text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now()); INSERT INTO schema_migrations (number, name) VALUES (1, '0001_initial.sql')`); err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(database.Close)
	if _, err := database.Migrate(t.Context()); !errors.Is(err, store.ErrMissingChecksum) {
		t.Errorf("error = %v, want ErrMissingChecksum", err)
	}
}

func TestTwoReplicasStartTogether(t *testing.T) {
	t.Parallel()

	databaseURL := storetest.DatabaseURL(t)
	var group sync.WaitGroup
	var appliedTotal atomic.Int64
	for range 2 {
		group.Go(func() {
			replica, err := store.Open(t.Context(), databaseURL)
			if err != nil {
				t.Error(err)
				return
			}
			defer replica.Close()
			names, err := replica.Migrate(t.Context())
			if err != nil {
				t.Error(err)
			}
			appliedTotal.Add(int64(len(names)))
		})
	}
	group.Wait()
	known, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	if int(appliedTotal.Load()) != len(known) {
		t.Errorf("replicas applied %d migrations together, want %d", appliedTotal.Load(), len(known))
	}
	replica, err := store.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replica.Close)
	if names, err := replica.Migrate(t.Context()); err != nil || len(names) != 0 {
		t.Errorf("a later start applied %v, %v", names, err)
	}
}

func TestDecisionLogIsAppendOnly(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	if _, recorded, err := database.Record(t.Context(), acquire(t, database), decision("a"), snapshot(7, "a"), build); err != nil || !recorded {
		t.Fatalf("recorded = %t, %v", recorded, err)
	}
	pool := storetest.Pool(t, databaseURL)
	for _, statement := range []string{
		`UPDATE decisions SET outcome = 'merge'`,
		`DELETE FROM decisions`,
		`TRUNCATE decisions`,
		`INSERT INTO decisions (repository, number, head_sha, base_branch, outcome, code_outcome, reasons, facts, policy_version, peephole_version, fingerprint)
			OVERRIDING SYSTEM VALUE SELECT repository, number, head_sha, base_branch, outcome, code_outcome, reasons, facts, policy_version, peephole_version, fingerprint FROM decisions
			ON CONFLICT DO NOTHING; UPDATE decisions SET reasons = '[]'`,
		`SET session_replication_role = replica; DELETE FROM decisions`,
	} {
		_, err := pool.Exec(t.Context(), statement)
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || !strings.Contains(refused.Message, "append-only") {
			t.Errorf("%s: error = %v, want a refusal", statement, err)
		}
	}
	var count int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM decisions WHERE outcome = 'hold'`).Scan(&count); err != nil || count != 1 {
		t.Errorf("%d untouched decisions, %v", count, err)
	}
}

func TestRecordSkipsRepetition(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	lease := acquire(t, database)
	record := func(d policy.Decision, version string) (int64, bool) {
		t.Helper()
		id, recorded, err := database.Record(t.Context(), lease, d, facts.Snapshot{Subject: d.Subject}, version)
		if err != nil {
			t.Fatal(err)
		}
		return id, recorded
	}
	soaking := policy.Reason{Code: policy.Soaking, Outcome: policy.Hold, Detail: "until Friday"}
	first, recorded := record(decision("a", soaking), build)
	if !recorded {
		t.Error("the first decision was not recorded")
	}
	if id, again := record(decision("a", soaking), build); again || id != first {
		t.Errorf("an equal decision was recorded again as %d", id)
	}
	for name, next := range map[string]policy.Decision{"another head": decision("b", soaking), "another reason": decision("a")} {
		if _, recorded := record(next, build); !recorded {
			t.Errorf("%s was not recorded", name)
		}
	}
	if _, recorded := record(decision("a"), "v0.0.1"); !recorded {
		if _, recorded = record(decision("b"), "v0.0.1"); !recorded {
			t.Error("a decision by another build was not recorded")
		}
	}

	approval := decision("a")
	approval.Outcome, approval.CodeOutcome = policy.Merge, policy.Merge
	approval.Verdict = &review.Verdict{Model: "test-model"}
	for _, expiry := range []time.Duration{-time.Second, time.Hour, 2 * time.Hour} {
		at := time.Now().Add(expiry)
		approval.ExpiresAt = &at
		if _, recorded := record(approval, build); !recorded {
			t.Error("an approval was not recorded")
		}
	}
	var latestExpiry time.Time
	if err := storetest.Pool(t, databaseURL).QueryRow(t.Context(), `SELECT expires_at FROM decisions ORDER BY id DESC LIMIT 1`).Scan(&latestExpiry); err != nil || time.Until(latestExpiry) < time.Hour {
		t.Errorf("the log says the approval expires at %v, %v; want the renewed expiry", latestExpiry, err)
	}
	var model, policyVersion string
	if err := storetest.Pool(t, databaseURL).QueryRow(t.Context(), `SELECT model, policy_version FROM decisions ORDER BY id DESC LIMIT 1`).Scan(&model, &policyVersion); err != nil || model != "test-model" || policyVersion != "sha256:p" {
		t.Errorf("model %q, policy %q, %v", model, policyVersion, err)
	}
}

func TestZeroCharactersDoNotKeepADecisionOutOfTheLog(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	lease := acquire(t, database)
	const hostile = "a\x00b \\u0000 \\"
	gathered := snapshot(7, "a")
	gathered.Title, gathered.Author.Login, gathered.Unexpected = hostile, hostile, append(gathered.Unexpected, line(hostile))
	refusal := decision("a", policy.Reason{Code: policy.ReleaseWithdrawn, Outcome: policy.Hold, Detail: hostile})
	refusal.Verdict = &review.Verdict{Model: hostile, Summary: hostile}
	if _, err := database.SaveSnapshot(t.Context(), lease, gathered); err != nil {
		t.Error(err)
	}
	if _, recorded, err := database.Record(t.Context(), lease, refusal, gathered, build); err != nil || !recorded {
		t.Errorf("recorded = %t, %v", recorded, err)
	}
	if err := database.Observe(t.Context(), updateOf(hostile), facts.Observation{Digest: hostile}); err != nil {
		t.Error(err)
	}
	if seen, err := database.Sightings(t.Context(), updateOf(hostile)); err != nil || seen.FirstSeenAt.IsZero() {
		t.Errorf("sightings = %+v, %v", seen, err)
	}
	var detail, title string
	if err := storetest.Pool(t, databaseURL).QueryRow(t.Context(), `SELECT reasons->0->>'detail', facts->>'title' FROM decisions`).Scan(&detail, &title); err != nil || detail != "a\uFFFDb \\u0000 \\" || title != detail {
		t.Errorf("detail %q, title %q, %v", detail, title, err)
	}
}

func line(text string) facts.Line {
	return facts.Line{Path: text, Text: text}
}

func updateOf(name string) facts.Update {
	return facts.Update{Datasource: facts.Container, Registry: name, Package: name, NewVersion: name, NewDigest: name}
}

func TestLeases(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	mine := acquire(t, database)
	acquire(t, database)
	if _, held, err := database.Acquire(t.Context(), mine.Name, "other", time.Minute); err != nil || held {
		t.Errorf("another owner got a lease that is held: %t, %v", held, err)
	}
	if err := database.Release(t.Context(), store.Lease{Name: mine.Name, Owner: "other"}); err != nil {
		t.Error(err)
	}
	if _, held, _ := database.Acquire(t.Context(), mine.Name, "other", time.Minute); held {
		t.Error("somebody else could release the lease")
	}
	if err := database.Release(t.Context(), mine); err != nil {
		t.Error(err)
	}
	if _, held, err := database.Acquire(t.Context(), mine.Name, "other", -time.Second); err != nil || !held {
		t.Errorf("a released lease: %t, %v", held, err)
	}
	if _, held, err := database.Acquire(t.Context(), mine.Name, "me", time.Minute); err != nil || !held {
		t.Errorf("an expired lease: %t, %v", held, err)
	}
}

func TestOnlyOneOfManyGetsALease(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	var group sync.WaitGroup
	won := make(chan string, 10)
	for index := range cap(won) {
		group.Go(func() {
			owner := fmt.Sprintf("replica-%d", index)
			if _, held, err := database.Acquire(t.Context(), "work", owner, time.Minute); err != nil {
				t.Error(err)
			} else if held {
				won <- owner
			}
		})
	}
	group.Wait()
	if len(won) != 1 {
		t.Errorf("%d replicas hold the lease", len(won))
	}
}

func TestNothingIsWrittenWithoutTheLease(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	held := acquire(t, database)
	if _, _, err := database.Acquire(t.Context(), "expired", "me", -time.Second); err != nil {
		t.Fatal(err)
	}
	for _, lease := range []store.Lease{{Name: held.Name, Owner: "other"}, {Name: "expired", Owner: "me"}, {Name: "none", Owner: "me"}} {
		_, _, recordErr := database.Record(t.Context(), lease, decision("a"), snapshot(7, "a"), build)
		_, saveErr := database.SaveSnapshot(t.Context(), lease, snapshot(7, "a"))
		for name, err := range map[string]error{
			"record": recordErr, "snapshot": saveErr,
			"comment": database.SaveComment(t.Context(), lease, snapshot(7, "a").Subject, store.Comment{ID: 1}),
			"close":   database.CloseMissing(t.Context(), lease, repository, nil),
		} {
			if !errors.Is(err, store.ErrLeaseLost) {
				t.Errorf("%s under %+v: error = %v, want ErrLeaseLost", name, lease, err)
			}
		}
	}
}

func TestLastFailed(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	lease := acquire(t, database)
	failed := policy.Reason{Code: policy.InternalError, Outcome: policy.Hold}
	other := policy.Reason{Code: policy.Recovering, Outcome: policy.Hold, Detail: "not internal-error"}
	check := func(when string, want bool) {
		t.Helper()
		if got, err := database.LastFailed(t.Context(), decision("a").Subject); err != nil || got != want {
			t.Errorf("%s: %t, %v", when, got, err)
		}
	}
	check("without a decision", false)
	for _, step := range []struct {
		when   string
		next   policy.Decision
		failed bool
	}{{"after a failure", decision("a", failed), true}, {"after another hold", decision("a", other), false}, {"after a failure on another commit", decision("b", other, failed), true}, {"after an approval", decision("a"), false}} {
		if _, _, err := database.Record(t.Context(), lease, step.next, facts.Snapshot{Subject: step.next.Subject}, build); err != nil {
			t.Fatal(err)
		}
		check(step.when, step.failed)
	}
}

func TestSnapshotsAndComments(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	lease := acquire(t, database)
	for _, next := range []facts.Snapshot{snapshot(7, "a"), snapshot(7, "a"), snapshot(7, "b"), snapshot(8, "c")} {
		if comment, err := database.SaveSnapshot(t.Context(), lease, next); err != nil || comment != (store.Comment{}) {
			t.Fatalf("comment = %+v, %v", comment, err)
		}
	}
	want := store.Comment{ID: 99, Digest: "d"}
	if err := database.SaveComment(t.Context(), lease, snapshot(7, "a").Subject, want); err != nil {
		t.Fatal(err)
	}
	if got, err := database.SaveSnapshot(t.Context(), lease, snapshot(7, "b")); err != nil || got != want {
		t.Errorf("comment = %+v, %v, want %+v", got, err, want)
	}
	for number, stored := range map[int]store.Comment{7: want, 8: {}} {
		if got, err := database.Comment(t.Context(), snapshot(number, "b").Subject); err != nil || got != stored {
			t.Errorf("comment of %d = %+v, %v", number, got, err)
		}
	}
	if _, err := database.Comment(t.Context(), snapshot(9, "a").Subject); err == nil {
		t.Error("a pull request that was never saved has a comment")
	}
	if err := database.CloseMissing(t.Context(), lease, repository, []int{8}); err != nil {
		t.Fatal(err)
	}
	var heads, open int
	if err := storetest.Pool(t, databaseURL).QueryRow(t.Context(), `SELECT (SELECT count(*) FROM heads), (SELECT number FROM pull_requests WHERE open)`).Scan(&heads, &open); err != nil || heads != 3 || open != 8 {
		t.Errorf("%d heads, open pull request %d, %v", heads, open, err)
	}
	if err := database.CloseMissing(t.Context(), lease, repository, nil); err != nil {
		t.Error(err)
	}
}

// TestMissingTablesAreReported makes every statement fail in turn and checks
// that the first failure is the one reported.
func TestMissingTablesAreReported(t *testing.T) {
	t.Parallel()

	for table, act := range map[string]func(*store.Store, store.Lease) error{
		"leases": func(database *store.Store, lease store.Lease) error {
			return database.CloseMissing(t.Context(), lease, repository, nil)
		},
		"pull_requests": func(database *store.Store, lease store.Lease) error {
			_, err := database.SaveSnapshot(t.Context(), lease, snapshot(7, "a"))
			return err
		},
		"decisions": func(database *store.Store, lease store.Lease) error {
			_, err := database.LastFailed(t.Context(), decision("a").Subject)
			_, _, recording := database.Record(t.Context(), lease, decision("a"), snapshot(7, "a"), build)
			return errors.Join(recording, err)
		},
		"soak_ledger": func(database *store.Store, _ store.Lease) error {
			_, err := database.Sightings(t.Context(), facts.Update{})
			return errors.Join(database.Observe(t.Context(), facts.Update{}, facts.Observation{}), err)
		},
	} {
		database, databaseURL := storetest.OpenWithURL(t)
		lease := acquire(t, database)
		if _, err := storetest.Pool(t, databaseURL).Exec(t.Context(), "DROP TABLE "+table+" CASCADE"); err != nil {
			t.Fatal(err)
		}
		var missing *pgconn.PgError
		if err := act(database, lease); !errors.As(err, &missing) || missing.Code != "42P01" || !strings.Contains(missing.Message, table) {
			t.Errorf("without %s: %v", table, err)
		}
	}
}

func TestFailuresAreReported(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	lease := acquire(t, database)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, acquireErr := database.Acquire(ctx, "x", "me", time.Minute)
	_, migrateErr := database.Migrate(ctx)
	_, seenErr := database.Sightings(ctx, facts.Update{})
	_, saveErr := database.SaveSnapshot(ctx, lease, snapshot(7, "a"))
	_, _, recordErr := database.Record(ctx, lease, decision("a"), snapshot(7, "a"), build)
	for name, err := range map[string]error{"acquire": acquireErr, "migrate": migrateErr, "ledger": seenErr, "observe": database.Observe(ctx, facts.Update{}, facts.Observation{}), "snapshot": saveErr, "record": recordErr, "release": database.Release(ctx, lease)} {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}

func TestTheLogNamesTheBaseAnApprovalRestsOn(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	lease := acquire(t, database)
	approval := decision("a")
	approval.Outcome, approval.SearchedBase = policy.Merge, "searched"
	if _, _, err := database.Record(t.Context(), lease, approval, snapshot(7, "a"), build); err != nil {
		t.Fatal(err)
	}
	var base string
	if err := storetest.Pool(t, databaseURL).QueryRow(t.Context(), `SELECT facts->>'searched_base' FROM decisions`).Scan(&base); err != nil || base != "searched" {
		t.Errorf("searched base %q, %v", base, err)
	}
}
