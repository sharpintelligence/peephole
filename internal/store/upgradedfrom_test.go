package store_test

import (
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

// upgradedFrom gives an empty database the first migrations up to the newest
// of an earlier build, runs the statements that seed it, and applies the rest.
// The statements see the schema of that build, whatever migrations come later.
func upgradedFrom(t *testing.T, newest int, seed ...string) (*store.Store, *pgxpool.Pool) {
	t.Helper()
	databaseURL := storetest.DatabaseURL(t)
	earlier, err := store.OpenEarlier(t.Context(), databaseURL, newest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(earlier.Close)
	if applied, err := earlier.Migrate(t.Context()); err != nil || len(applied) != newest {
		t.Fatalf("the earlier build applied %v, %v", applied, err)
	}
	pool := storetest.Pool(t, databaseURL)
	for _, statement := range seed {
		if _, err := pool.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	want, err := store.MigrationsFrom(newest + 1)
	if err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(database.Close)
	if applied, err := database.Migrate(t.Context()); err != nil || !slices.Equal(applied, want) {
		t.Fatalf("applied %v, want %v, %v", applied, want, err)
	}
	return database, pool
}
