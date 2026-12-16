package store

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

const migrationLock = "peephole-migrations"

// ErrNewerSchema means a newer peephole has already changed this database.
var ErrNewerSchema = errors.New("the database schema is newer than this build")

//go:embed migrations/*.sql
var migrationFiles embed.FS

type migration struct {
	number int
	name   string
	script string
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
	if _, err := transaction.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (number integer PRIMARY KEY, name text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return nil, err
	}
	var current int
	if err := transaction.QueryRow(ctx, `SELECT coalesce(max(number), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return nil, err
	}
	if newest := migrations[len(migrations)-1].number; current > newest {
		return nil, fmt.Errorf("%w: at %d, this build knows %d", ErrNewerSchema, current, newest)
	}
	var applied []string
	for _, pending := range migrations {
		if pending.number <= current {
			continue
		}
		if _, err := transaction.Exec(ctx, pending.script); err != nil {
			return nil, fmt.Errorf("%s: %w", pending.name, err)
		}
		if _, err := transaction.Exec(ctx, `INSERT INTO schema_migrations (number, name) VALUES ($1, $2)`, pending.number, pending.name); err != nil {
			return nil, err
		}
		applied = append(applied, pending.name)
	}
	return applied, nil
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
		number, err := strconv.Atoi(prefix)
		if err != nil || number != index+1 {
			return nil, fmt.Errorf("migration %s is out of sequence", name)
		}
		script, err := fs.ReadFile(files, path)
		if err != nil {
			return nil, err
		}
		migrations = append(migrations, migration{number: number, name: name, script: string(script)})
	}
	if len(migrations) == 0 {
		return nil, errors.New("no migrations are embedded")
	}
	return migrations, nil
}
