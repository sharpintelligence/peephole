package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const newestState = `SELECT modified FROM vulnerability_database_states WHERE address = $1`

// NewestState returns when the vulnerability database at an address had last
// changed in the newest state that was used, and the zero time if none was.
func (s *Store) NewestState(ctx context.Context, address string) (time.Time, error) {
	var newest time.Time
	err := s.pool.QueryRow(ctx, newestState, address).Scan(&newest)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, fmt.Errorf("read the newest state of a vulnerability database: %w", err)
	}
	return newest, nil
}

// SaveState remembers a state that was used, unless a newer one is known, and
// returns the newest. That is a later one than the given if another replica
// has used it in the meantime. Postgres keeps microseconds, so the returned
// time can be earlier than the given by less than one.
func (s *Store) SaveState(ctx context.Context, address string, modified time.Time) (time.Time, error) {
	var newest time.Time
	err := s.write(ctx, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(ctx, `INSERT INTO vulnerability_database_states AS known (address, modified) VALUES ($1, $2)
			ON CONFLICT (address) DO UPDATE SET modified = excluded.modified, saved_at = now() WHERE known.modified < excluded.modified`, address, modified); err != nil {
			return err
		}
		return transaction.QueryRow(ctx, newestState, address).Scan(&newest)
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("save the state of a vulnerability database: %w", err)
	}
	return newest, nil
}
