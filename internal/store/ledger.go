package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// versionMissing stands in the ledger for the content of a version the registry does not have.
const versionMissing = "missing"

// Observe records what the registry answered about the version of an update.
// The time is the database's own minus the age of the answer, which keeps a
// wrong clock of one replica out of the ledger.
func (s *Store) Observe(ctx context.Context, update facts.Update, answer facts.Observation) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO soak_ledger (datasource, registry, package, version, content, first_seen_at, last_seen_at, pushed_at)
		VALUES ($1, $2, $3, $4, $5, now() - $6::interval, now() - $6::interval, $7)
		ON CONFLICT (datasource, registry, package, version, content) DO UPDATE SET
			last_seen_at = greatest(soak_ledger.last_seen_at, excluded.last_seen_at),
			pushed_at = greatest(soak_ledger.pushed_at, excluded.pushed_at)`,
		append(ledgerKey(update), clean(cmp.Or(answer.Digest, versionMissing)), answer.Age, answer.PushedAt)...)
	if err != nil {
		return fmt.Errorf("write soak ledger: %w", err)
	}
	return nil
}

// Sightings returns what was observed about the content an update pins. It is
// empty if the registry was never seen to serve it for this version.
//
// The tag went back if content it served before the pinned one, or the content
// the update replaces, was seen after the pinned one was seen for the last time.
func (s *Store) Sightings(ctx context.Context, update facts.Update) (facts.Sightings, error) {
	var found facts.Sightings
	var moved, missing *time.Time
	err := s.pool.QueryRow(ctx, `
		WITH answers AS (
			SELECT content, first_seen_at, last_seen_at, pushed_at FROM soak_ledger
			WHERE datasource = $1 AND registry = $2 AND package = $3 AND version = $4
		), seen AS (
			SELECT * FROM answers WHERE content <> $7
		)
		SELECT pinned.first_seen_at, pinned.last_seen_at, pinned.pushed_at,
			(SELECT min(other.first_seen_at) FROM seen other WHERE other.first_seen_at > pinned.first_seen_at),
			(SELECT last_seen_at FROM answers WHERE content = $7 AND last_seen_at > pinned.last_seen_at),
			EXISTS (
				SELECT FROM seen other
				WHERE other.last_seen_at > pinned.last_seen_at
					AND (other.first_seen_at <= pinned.first_seen_at OR other.content = $6)
			),
			NOT EXISTS (SELECT FROM seen WHERE content = $6),
			EXISTS (SELECT FROM seen WHERE content <> $5)
		FROM seen pinned WHERE pinned.content = $5`,
		append(ledgerKey(update), clean(update.NewDigest), clean(update.OldDigest), versionMissing)...).
		Scan(&found.FirstSeenAt, &found.LastSeenAt, &found.PushedAt, &moved, &missing, &found.WentBack, &found.ReplacedUnseen, &found.OtherContent)
	if errors.Is(err, pgx.ErrNoRows) {
		return facts.Sightings{}, nil
	}
	if err != nil {
		return facts.Sightings{}, fmt.Errorf("read soak ledger: %w", err)
	}
	if moved != nil {
		found.MovedAt = *moved
	}
	if missing != nil {
		found.MissingAt = *missing
	}
	return found, nil
}

func ledgerKey(update facts.Update) []any {
	return []any{update.Datasource, clean(update.Registry), clean(update.Datasource.Canonical(update.Package)), clean(update.NewVersion)}
}
