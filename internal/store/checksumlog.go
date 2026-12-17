package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// LogHead returns the newest signed state of a checksum log that was seen,
// and nothing if there is none. Verifier names the key that checked it.
func (s *Store) LogHead(ctx context.Context, verifier string) ([]byte, error) {
	var head []byte
	err := s.pool.QueryRow(ctx, `SELECT head FROM checksum_log_heads WHERE verifier = $1`, verifier).Scan(&head)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("read checksum log head: %w", err)
	}
	return head, nil
}

// SaveLogHead replaces the state known as old. It reports false if another
// replica saved one in the meantime.
func (s *Store) SaveLogHead(ctx context.Context, verifier string, old, next []byte) (bool, error) {
	statement := `UPDATE checksum_log_heads SET head = $3, saved_at = now() WHERE verifier = $1 AND head = $2`
	if len(old) == 0 {
		statement = `INSERT INTO checksum_log_heads (verifier, head) SELECT $1, $3 WHERE length($2::bytea) = 0 ON CONFLICT DO NOTHING`
		old = []byte{}
	}
	result, err := s.pool.Exec(ctx, statement, verifier, old, next)
	if err != nil {
		return false, fmt.Errorf("save checksum log head: %w", err)
	}
	return result.RowsAffected() == 1, nil
}
