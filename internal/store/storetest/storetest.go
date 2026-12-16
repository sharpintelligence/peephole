// Package storetest gives each test its own Postgres schema.
package storetest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sharpintelligence/peephole/internal/store"
)

// Environment variables that point the tests at a database.
const (
	EnvDatabaseURL     = "PEEPHOLE_TEST_DATABASE_URL"
	EnvRequireDatabase = "PEEPHOLE_TEST_REQUIRE_DATABASE"

	cleanupTimeout = 30 * time.Second
	poolMaxConns   = "5"
)

// DatabaseURL creates an empty schema, removed after the test, and returns a URL that uses it.
func DatabaseURL(tb testing.TB) string {
	tb.Helper()
	base := os.Getenv(EnvDatabaseURL)
	if base == "" {
		if os.Getenv(EnvRequireDatabase) == "true" {
			tb.Fatalf("%s is unset but %s=true", EnvDatabaseURL, EnvRequireDatabase)
		}
		tb.Skipf("%s is unset; skipping Postgres integration test", EnvDatabaseURL)
	}

	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		tb.Fatalf("%s must be a postgres:// URL", EnvDatabaseURL)
	}

	schema := "t_" + randomHex(tb, 8)
	createSchema(tb, base, schema)

	query := u.Query()
	query.Set("search_path", schema)
	if !query.Has("pool_max_conns") {
		query.Set("pool_max_conns", poolMaxConns)
	}
	u.RawQuery = query.Encode()
	return u.String()
}

// Open returns a migrated store in its own schema.
func Open(tb testing.TB) *store.Store {
	tb.Helper()
	st, _ := OpenWithURL(tb)
	return st
}

// OpenWithURL is Open and also returns the URL.
func OpenWithURL(tb testing.TB) (*store.Store, string) {
	tb.Helper()
	databaseURL := DatabaseURL(tb)
	st, err := store.Open(tb.Context(), databaseURL)
	if err != nil {
		tb.Fatalf("open store: %v", err)
	}
	tb.Cleanup(st.Close)
	if _, err := st.Migrate(tb.Context()); err != nil {
		tb.Fatalf("migrate: %v", err)
	}
	return st, databaseURL
}

// OpenAt migrates the schema a URL from DatabaseURL points at and returns its store.
func OpenAt(tb testing.TB, databaseURL string) (*store.Store, error) {
	tb.Helper()
	st, err := store.Open(tb.Context(), databaseURL)
	if err != nil {
		return nil, err
	}
	tb.Cleanup(st.Close)
	if _, err := st.Migrate(tb.Context()); err != nil {
		return nil, err
	}
	return st, nil
}

// Pool returns a plain connection pool for checks the store does not offer.
func Pool(tb testing.TB, databaseURL string) *pgxpool.Pool {
	tb.Helper()
	pool, err := pgxpool.New(tb.Context(), databaseURL)
	if err != nil {
		tb.Fatalf("open pool: %v", err)
	}
	tb.Cleanup(pool.Close)
	return pool
}

func createSchema(tb testing.TB, databaseURL, schema string) {
	tb.Helper()
	ident := pgx.Identifier{schema}.Sanitize()
	if err := execOnce(tb.Context(), databaseURL, "CREATE SCHEMA "+ident); err != nil {
		tb.Fatalf("create schema %s: %v", schema, err)
	}
	tb.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(tb.Context()), cleanupTimeout)
		defer cancel()
		if err := execOnce(ctx, databaseURL, "DROP SCHEMA "+ident+" CASCADE"); err != nil {
			tb.Errorf("drop schema %s: %v", schema, err)
		}
	})
}

func execOnce(ctx context.Context, databaseURL, sql string) error {
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	_, err = conn.Exec(ctx, sql)
	return err
}

func randomHex(tb testing.TB, n int) string {
	tb.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		tb.Fatalf("random schema name: %v", err)
	}
	return hex.EncodeToString(b)
}
