package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// Observe records that the registry served this content for the version of an
// update. Age is how long ago it answered. Taking it off the database's clock
// keeps a wrong clock of one replica out of the ledger.
func (s *Store) Observe(ctx context.Context, update facts.Update, content string, age time.Duration) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO soak_ledger (datasource, registry, package, version, content, first_seen_at, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, now() - $6::interval, now() - $6::interval)
		ON CONFLICT (datasource, registry, package, version, content)
		DO UPDATE SET last_seen_at = greatest(soak_ledger.last_seen_at, excluded.last_seen_at)`,
		append(ledgerKey(update), clean(content), age)...)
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
	var moved *time.Time
	err := s.pool.QueryRow(ctx, `
		WITH seen AS (
			SELECT content, first_seen_at, last_seen_at FROM soak_ledger
			WHERE datasource = $1 AND registry = $2 AND package = $3 AND version = $4
		)
		SELECT pinned.first_seen_at, pinned.last_seen_at,
			(SELECT min(other.first_seen_at) FROM seen other WHERE other.first_seen_at > pinned.first_seen_at),
			EXISTS (
				SELECT FROM seen other
				WHERE other.content <> pinned.content AND other.last_seen_at > pinned.last_seen_at
					AND (other.first_seen_at <= pinned.first_seen_at OR other.content = $6)
			)
		FROM seen pinned WHERE pinned.content = $5`,
		append(ledgerKey(update), clean(update.NewDigest), clean(update.OldDigest))...).
		Scan(&found.FirstSeenAt, &found.LastSeenAt, &moved, &found.WentBack)
	if errors.Is(err, pgx.ErrNoRows) {
		return facts.Sightings{}, nil
	}
	if err != nil {
		return facts.Sightings{}, fmt.Errorf("read soak ledger: %w", err)
	}
	if moved != nil {
		found.MovedAt = *moved
	}
	return found, nil
}

func ledgerKey(update facts.Update) []any {
	return []any{update.Datasource, clean(update.Registry), clean(update.Datasource.Canonical(update.Package)), clean(update.NewVersion)}
}
