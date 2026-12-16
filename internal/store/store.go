// Package store keeps peephole's state in Postgres: pull requests and their
// heads, the soak ledger, leases and the append-only decision log.
package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	applicationName = "peephole"
	connectTimeout  = 10 * time.Second
	maxConnections  = 5
)

// ErrInvalidURL means the database URL could not be parsed. It does not repeat the URL, which holds a password.
var ErrInvalidURL = errors.New("invalid database URL")

// Store is a connection pool.
type Store struct {
	pool *pgxpool.Pool
}

// Open connects to the database.
func Open(ctx context.Context, databaseURL string) (*Store, error) {
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, ErrInvalidURL
	}
	config.MaxConns = maxConnections
	config.ConnConfig.RuntimeParams["application_name"] = applicationName
	config.ConnConfig.ConnectTimeout = connectTimeout
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to database: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Close closes every connection.
func (s *Store) Close() {
	s.pool.Close()
}

// Ping checks that the database answers.
func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}
