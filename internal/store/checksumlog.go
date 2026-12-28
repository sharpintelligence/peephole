package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const setAsideMark = " set aside "

// ErrLogHeadUnknown means that nothing is saved for this key, or that it was
// set aside already.
var ErrLogHeadUnknown = errors.New("no state of the checksum database that is in use is saved for this key")

// SavedLogHead is the newest signed state of a checksum log that was seen with
// a key, or one that was set aside.
type SavedLogHead struct {
	Verifier string
	Head     []byte
	SavedAt  time.Time
}

// SavedLogFork is what was seen when a checksum log did not continue Head. Its
// kind is "proof" or "marker".
type SavedLogFork struct {
	Verifier string
	Kind     string
	Head     []byte
	Evidence string
	SeenAt   time.Time
}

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
	result, err := s.writeOnce(ctx, statement, verifier, old, next)
	if err != nil {
		return false, fmt.Errorf("save checksum log head: %w", err)
	}
	return result.RowsAffected() == 1, nil
}

// LogFork returns the record that the checksum log of a key does not continue
// the saved state, if there is one: the proof, or the marker without a proof.
func (s *Store) LogFork(ctx context.Context, verifier string) (kind, evidence string, seenAt time.Time, found bool, err error) {
	err = s.pool.QueryRow(ctx, `SELECT kind, evidence, seen_at FROM checksum_log_forks WHERE verifier = $1 ORDER BY kind = 'proof' DESC LIMIT 1`, verifier).Scan(&kind, &evidence, &seenAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", time.Time{}, false, nil
	}
	if err != nil {
		return "", "", time.Time{}, false, fmt.Errorf("read record of another checksum log: %w", err)
	}
	return kind, evidence, seenAt, true, nil
}

const saveLogFork = `
	INSERT INTO checksum_log_forks (verifier, kind, head, evidence)
	SELECT verifier, $2, $3, $4 FROM checksum_log_heads WHERE verifier = $1 FOR KEY SHARE
	ON CONFLICT (verifier, kind) DO NOTHING`

// SaveLogFork keeps the first record of each kind for a key. It saves nothing
// if no state of the key is saved, because the key was then set aside after
// the record was made. A state that another replica has replaced by a newer
// one does not matter: a proof against the older one stays true.
func (s *Store) SaveLogFork(ctx context.Context, verifier, kind string, head []byte, evidence string) error {
	if _, err := s.writeOnce(ctx, saveLogFork, verifier, kind, head, evidence); err != nil {
		return fmt.Errorf("save %s of another checksum log: %w", kind, err)
	}
	return nil
}

// LogHeads lists every saved state, also those that were set aside.
func (s *Store) LogHeads(ctx context.Context) ([]SavedLogHead, error) {
	return listed[SavedLogHead](ctx, s, `SELECT verifier, head, saved_at FROM checksum_log_heads ORDER BY verifier`)
}

// LogForks lists every record of another checksum log, also those that were
// set aside.
func (s *Store) LogForks(ctx context.Context) ([]SavedLogFork, error) {
	return listed[SavedLogFork](ctx, s, `SELECT verifier, kind, head, evidence, seen_at FROM checksum_log_forks ORDER BY verifier, id`)
}

func listed[Row any](ctx context.Context, s *Store, query string) ([]Row, error) {
	rows, err := s.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list checksum log: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Row])
	if err != nil {
		return nil, fmt.Errorf("list checksum log: %w", err)
	}
	return found, nil
}

// SetLogHeadAside renames the saved state of a key and its records, so that the
// next state is trusted as the first one was, and returns the new name. It
// deletes nothing.
func (s *Store) SetLogHeadAside(ctx context.Context, verifier string, at time.Time) (string, error) {
	if strings.Contains(verifier, setAsideMark) {
		return "", ErrLogHeadUnknown
	}
	aside := verifier + setAsideMark + at.UTC().Format(time.RFC3339)
	err := s.write(ctx, func(transaction pgx.Tx) error {
		renamed := int64(0)
		for _, statement := range []string{
			`UPDATE checksum_log_heads SET verifier = $2 WHERE verifier = $1`,
			`UPDATE checksum_log_forks SET verifier = $2 WHERE verifier = $1`,
		} {
			result, err := transaction.Exec(ctx, statement, verifier, aside)
			if err != nil {
				return err
			}
			renamed += result.RowsAffected()
		}
		if renamed == 0 {
			return ErrLogHeadUnknown
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("set checksum log head aside: %w", err)
	}
	return aside, nil
}
