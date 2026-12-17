package store

import (
	"context"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sharpintelligence/peephole/internal/review"
)

const outdatedMessage = "this replica is older than its database and is being replaced; try again"

type newerSchema struct {
	once sync.Once
	act  func(error)
}

// OnNewerSchema sets what is called, once, when a newer build has migrated the
// database while this one runs. Set it before the store is used by more than
// one goroutine.
func (s *Store) OnNewerSchema(act func(error)) {
	s.newer.act = act
}

// write runs work in a transaction that changes the database. A newer build
// can have rules this one does not know, so nothing is written once its
// migrations are applied: the shared lock keeps a migration from starting
// before the transaction ends, and waits for one that runs. If this process
// dies in between, Postgres ends the transaction after idleLimit. The check reads
// what is committed by then, which needs a statement and an isolation level
// that look again after the wait.
func (s *Store) write(ctx context.Context, work func(pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite}, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(ctx, `SELECT set_config('idle_in_transaction_session_timeout', $2, true), pg_advisory_xact_lock_shared(hashtext($1 || current_schema()))`, migrationLock, idleLimit); err != nil {
			return err
		}
		if err := s.checkSchema(ctx, transaction); err != nil {
			return err
		}
		return work(transaction)
	})
}

// writeOnce is write for a single statement.
func (s *Store) writeOnce(ctx context.Context, statement string, arguments ...any) (tag pgconn.CommandTag, err error) {
	err = s.write(ctx, func(transaction pgx.Tx) error {
		tag, err = transaction.Exec(ctx, statement, arguments...)
		return err
	})
	return tag, err
}

func (s *Store) checkSchema(ctx context.Context, from querier) error {
	known := s.migrations[len(s.migrations)-1].number
	var applied int
	if err := from.QueryRow(ctx, `SELECT coalesce(max(number), 0) FROM schema_migrations`).Scan(&applied); err != nil {
		return err
	}
	if applied <= known {
		return nil
	}
	err := fmt.Errorf("%w: migration %d is applied but this build knows only up to %d (%w)", ErrNewerSchema, applied, known, review.Refuse(review.Outdated, outdatedMessage))
	s.newer.once.Do(func() {
		if s.newer.act != nil {
			s.newer.act(err)
		}
	})
	return err
}
