package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrLeaseLost means another process may now own the work, so nothing was written.
var ErrLeaseLost = errors.New("lease lost")

// RepositoryLease is how the names of the leases begin that are needed to work on a repository.
const RepositoryLease = "repository:"

// Lease is a named claim on work. Writes made under it fail once it has expired or moved.
type Lease struct {
	Name  string
	Owner string
}

// Acquire claims or renews a lease. It reports false when another owner holds it.
func (s *Store) Acquire(ctx context.Context, name, owner string, duration time.Duration) (Lease, bool, error) {
	tag, err := s.writeOnce(ctx, `
		INSERT INTO leases (name, owner, expires_at) VALUES ($1, $2, clock_timestamp() + $3)
		ON CONFLICT (name) DO UPDATE SET owner = excluded.owner, expires_at = excluded.expires_at
		WHERE leases.owner = excluded.owner OR leases.expires_at <= clock_timestamp()`, name, owner, duration)
	if err != nil {
		return Lease{}, false, fmt.Errorf("acquire lease %s: %w", name, err)
	}
	return Lease{Name: name, Owner: owner}, tag.RowsAffected() == 1, nil
}

// Release gives a lease up early. Releasing a lease that moved does nothing.
func (s *Store) Release(ctx context.Context, lease Lease) error {
	if _, err := s.writeOnce(ctx, `DELETE FROM leases WHERE name = $1 AND owner = $2`, lease.Name, lease.Owner); err != nil {
		return fmt.Errorf("release lease %s: %w", lease.Name, err)
	}
	return nil
}

func (s *Store) underLease(ctx context.Context, lease Lease, work func(pgx.Tx) error) error {
	return s.write(ctx, func(transaction pgx.Tx) error {
		var held bool
		err := transaction.QueryRow(ctx, `SELECT true FROM leases WHERE name = $1 AND owner = $2 AND expires_at > clock_timestamp() FOR UPDATE`, lease.Name, lease.Owner).Scan(&held)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLeaseLost
		}
		if err != nil {
			return err
		}
		return work(transaction)
	})
}
