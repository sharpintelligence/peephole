package store

import (
	"cmp"
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// Observe records what the registry answered about the version of an update.
// The time is the database's own minus the age of the answer, which keeps a
// wrong clock of one replica out of the ledger.
//
// Content that the registry serves again after it did not have the version
// has returned at the time of this answer: the first one with the content
// after the last without the version. An answer that is older than that gap,
// or one that only repeats a return already recorded, changes nothing.
//
// Content that could not be pulled is kept apart, because it is no sighting.
// It has returned with the first answer after the last one without it that has
// all of it, asked for by its digest. That the version serves it is no such
// answer: the manifest of a platform can still be missing.
func (s *Store) Observe(ctx context.Context, update facts.Update, answer facts.Observation) error {
	key := ledgerKey(update)
	err := s.write(ctx, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(ctx, recordAnswer, append(key, clean(cmp.Or(answer.Digest, facts.VersionMissing)), answer.Age, answer.PushedAt, facts.VersionMissing)...); err != nil {
			return err
		}
		if answer.Unpullable != "" {
			if _, err := transaction.Exec(ctx, recordGone, append(key, clean(answer.Unpullable), answer.Age)...); err != nil {
				return err
			}
		}
		if answer.Pullable == "" {
			return nil
		}
		_, err := transaction.Exec(ctx, recordReturn, append(key, clean(answer.Pullable), answer.Age)...)
		return err
	})
	if err != nil {
		return fmt.Errorf("write soak ledger: %w", err)
	}
	return nil
}

const (
	recordAnswer = `
		INSERT INTO soak_ledger (datasource, registry, package, version, content, first_seen_at, last_seen_at, pushed_at)
		VALUES ($1, $2, $3, $4, $5, now() - $6::interval, now() - $6::interval, $7)
		ON CONFLICT (datasource, registry, package, version, content) DO UPDATE SET
			last_seen_at = greatest(soak_ledger.last_seen_at, excluded.last_seen_at),
			pushed_at = greatest(soak_ledger.pushed_at, excluded.pushed_at),
			returned_at = CASE WHEN excluded.content <> $8 AND EXISTS (
				SELECT FROM soak_ledger gone
				WHERE (gone.datasource, gone.registry, gone.package, gone.version, gone.content) = ($1, $2, $3, $4, $8)
					AND gone.last_seen_at > coalesce(soak_ledger.returned_at, soak_ledger.first_seen_at)
					AND gone.last_seen_at <= excluded.last_seen_at
			) THEN excluded.last_seen_at ELSE soak_ledger.returned_at END`
	recordGone = `
		INSERT INTO soak_ledger_gone (datasource, registry, package, version, content, first_seen_at, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, now() - $6::interval, now() - $6::interval)
		ON CONFLICT (datasource, registry, package, version, content) DO UPDATE SET
			last_seen_at = greatest(soak_ledger_gone.last_seen_at, excluded.last_seen_at)`
	recordReturn = `
		UPDATE soak_ledger_gone SET returned_at = now() - $6::interval
		WHERE datasource = $1 AND registry = $2 AND package = $3 AND version = $4 AND content = $5
			AND last_seen_at <= now() - $6::interval AND (returned_at IS NULL OR returned_at < last_seen_at)`
)

// StillGone reports whether the content an update pins could not be pulled
// when the registry was last asked for all of it.
func (s *Store) StillGone(ctx context.Context, update facts.Update) (bool, error) {
	var gone bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT FROM soak_ledger_gone
			WHERE datasource = $1 AND registry = $2 AND package = $3 AND version = $4 AND content = $5
				AND (returned_at IS NULL OR returned_at < last_seen_at)
		)`, append(ledgerKey(update), clean(update.NewDigest))...).Scan(&gone)
	if err != nil {
		return false, fmt.Errorf("read soak ledger: %w", err)
	}
	return gone, nil
}

// Sightings returns what was observed about the content an update pins. It is
// empty if the registry was never seen to serve it for this version.
func (s *Store) Sightings(ctx context.Context, update facts.Update) (facts.Sightings, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT content, first_seen_at, last_seen_at, pushed_at, returned_at, false FROM soak_ledger
		WHERE datasource = $1 AND registry = $2 AND package = $3 AND version = $4
		UNION ALL
		SELECT content, first_seen_at, last_seen_at, NULL, returned_at, true FROM soak_ledger_gone
		WHERE datasource = $1 AND registry = $2 AND package = $3 AND version = $4`, ledgerKey(update)...)
	if err != nil {
		return facts.Sightings{}, fmt.Errorf("read soak ledger: %w", err)
	}
	entries, err := pgx.CollectRows(rows, pgx.RowToStructByPos[facts.LedgerEntry])
	if err != nil {
		return facts.Sightings{}, fmt.Errorf("read soak ledger: %w", err)
	}
	return facts.SightingsIn(entries, clean(update.NewDigest), clean(update.OldDigest)), nil
}

func ledgerKey(update facts.Update) []any {
	return []any{update.Datasource, clean(update.Registry), clean(update.Datasource.Canonical(update.Package)), clean(update.NewVersion)}
}
