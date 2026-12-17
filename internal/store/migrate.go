package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

const migrationLock = "peephole-migrations"

const reservedSuffix = "_reserved.sql"

var (
	// ErrNewerSchema means a newer peephole has already changed this database.
	ErrNewerSchema = errors.New("the database schema is newer than this build")

	// ErrUnknownMigration means the database has applied a migration number this build does not embed.
	ErrUnknownMigration = errors.New("the database has applied a migration this build does not have")

	// ErrChangedMigration means an applied migration no longer matches the embedded file of its number.
	ErrChangedMigration = errors.New("an applied migration was changed after it ran")

	// ErrMissingChecksum means an applied migration has no recorded checksum, or the table has no column
	// for it. Releases always record one, so only a database migrated by an unreleased build can lack it:
	// it is refused rather than trusted, and the way out is to recreate that database.
	ErrMissingChecksum = errors.New("an applied migration has no recorded checksum")

	// ErrMissingMigration means the applied migrations are not numbered 1 to the newest without a gap.
	ErrMissingMigration = errors.New("the database is missing an earlier migration")

	// ErrPlaceholderMigration means an embedded migration is a reserved name or has no statements. The
	// detection is best effort: it strips comments without parsing strings or dollar-quoted bodies, so it
	// catches the usual placeholders, not every script that does nothing.
	ErrPlaceholderMigration = errors.New("a migration is a placeholder")

	sqlComments = regexp.MustCompile(`(?s)--[^\n]*|/\*.*?\*/`)
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

type migration struct {
	number int
	name   string
	script string
	sum    []byte
}

// Migrate brings the schema up to date, one transaction for all pending
// migrations, and returns the names it applied.
func (s *Store) Migrate(ctx context.Context) ([]string, error) {
	migrations, err := loadMigrations(migrationFiles)
	if err != nil {
		return nil, err
	}
	var applied []string
	err = pgx.BeginFunc(ctx, s.pool, func(transaction pgx.Tx) error {
		applied, err = migrate(ctx, transaction, migrations)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return applied, nil
}

func migrate(ctx context.Context, transaction pgx.Tx, migrations []migration) ([]string, error) {
	if _, err := transaction.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1 || current_schema()))`, migrationLock); err != nil {
		return nil, err
	}
	if _, err := transaction.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (number integer PRIMARY KEY, name text NOT NULL, checksum bytea, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return nil, err
	}
	var hasChecksums bool
	if err := transaction.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'schema_migrations' AND column_name = 'checksum')`).Scan(&hasChecksums); err != nil {
		return nil, err
	}
	if !hasChecksums {
		return nil, fmt.Errorf("%w: schema_migrations has no checksum column, so it was made by a build from before checksums were recorded; no release did that, so drop the schema and start again", ErrMissingChecksum)
	}
	if err := verifyApplied(ctx, transaction, migrations); err != nil {
		return nil, err
	}
	var current int
	if err := transaction.QueryRow(ctx, `SELECT coalesce(max(number), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return nil, err
	}
	var applied []string
	for _, pending := range migrations {
		if pending.number <= current {
			continue
		}
		if _, err := transaction.Exec(ctx, pending.script); err != nil {
			return nil, fmt.Errorf("%s: %w", pending.name, err)
		}
		if _, err := transaction.Exec(ctx, `INSERT INTO schema_migrations (number, name, checksum) VALUES ($1, $2, $3)`, pending.number, pending.name, pending.sum); err != nil {
			return nil, err
		}
		applied = append(applied, pending.name)
	}
	return applied, nil
}

func verifyApplied(ctx context.Context, transaction pgx.Tx, migrations []migration) error {
	rows, err := transaction.Query(ctx, `SELECT number, name, checksum FROM schema_migrations ORDER BY number`)
	if err != nil {
		return err
	}
	defer rows.Close()
	newest := migrations[len(migrations)-1].number
	expected := 1
	for rows.Next() {
		var (
			number   int
			name     string
			checksum []byte
		)
		if err := rows.Scan(&number, &name, &checksum); err != nil {
			return err
		}
		switch {
		case number > newest:
			return fmt.Errorf("%w: migration %d (%s) is applied but this build knows only up to %d; run the build that applied it or a newer one", ErrNewerSchema, number, name, newest)
		case number < 1:
			return fmt.Errorf("%w: migration %d (%s); the table schema_migrations was edited by hand, restore it from a backup", ErrUnknownMigration, number, name)
		case number != expected:
			return fmt.Errorf("%w: migration %d (%s) is missing while %d (%s) is applied; restore the database from a backup", ErrMissingMigration, expected, migrations[expected-1].name, number, name)
		case checksum == nil:
			return fmt.Errorf("%w: migration %d (%s) was applied by a build from before checksums were recorded; no release did that, so drop the schema and start again", ErrMissingChecksum, number, name)
		case !bytes.Equal(checksum, migrations[number-1].sum):
			return fmt.Errorf("%w: migration %d (%s) differs from the file this build embeds; restore the file as it ran and add a new migration for the change, or run the build that applied it", ErrChangedMigration, number, name)
		}
		expected++
	}
	return rows.Err()
}

func isPlaceholder(script string) bool {
	for _, statement := range strings.Split(sqlComments.ReplaceAllString(script, ""), ";") {
		statement = strings.ToLower(strings.Join(strings.Fields(statement), " "))
		if statement != "" && statement != "select 1" {
			return false
		}
	}
	return true
}

func loadMigrations(files fs.FS) ([]migration, error) {
	names, err := fs.Glob(files, "migrations/*.sql")
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	var migrations []migration
	for index, path := range names {
		name := strings.TrimPrefix(path, "migrations/")
		prefix, _, _ := strings.Cut(name, "_")
		number, _ := strconv.Atoi(prefix)
		if strings.HasSuffix(name, reservedSuffix) {
			return nil, fmt.Errorf("%w: %s is reserved; delete it and number the real migration when it merges", ErrPlaceholderMigration, name)
		}
		if number != index+1 {
			return nil, fmt.Errorf("migration %s is out of sequence", name)
		}
		script, err := fs.ReadFile(files, path)
		if err != nil {
			return nil, err
		}
		if isPlaceholder(string(script)) {
			return nil, fmt.Errorf("%w: %s has no statements; write it or delete it", ErrPlaceholderMigration, name)
		}
		sum := sha256.Sum256(bytes.ReplaceAll(script, []byte("\r\n"), []byte("\n")))
		migrations = append(migrations, migration{number: number, name: name, script: string(script), sum: sum[:]})
	}
	if len(migrations) == 0 {
		return nil, errors.New("no migrations are embedded")
	}
	return migrations, nil
}
