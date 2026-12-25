package store_test

import (
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sharpintelligence/peephole/internal/store"
)

func migrateAgainFrom(t *testing.T, database *store.Store, pool *pgxpool.Pool, number int) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), `DELETE FROM schema_migrations WHERE number >= $1`, number); err != nil {
		t.Fatal(err)
	}
	want, err := store.MigrationsFrom(number)
	if err != nil {
		t.Fatal(err)
	}
	if applied, err := database.Migrate(t.Context()); err != nil || !slices.Equal(applied, want) {
		t.Fatalf("applied %v, want %v, %v", applied, want, err)
	}
}
