package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// SeenWithout records which newer tags the registry listed for the package of
// an update, age ago. It returns for each when peephole last saw a list without
// it. A tag that was in the first list is left out: nobody knows how old it is.
func (s *Store) SeenWithout(ctx context.Context, update facts.Update, newer []string, age time.Duration) (map[string]time.Time, error) {
	name, number := clean(update.Datasource.Canonical(update.Package)), clean(update.NewVersion)
	if update.Datasource != facts.Container {
		name = string(update.Datasource) + ":" + name
	}
	absent := map[string]time.Time{}
	err := s.write(ctx, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(ctx, `
			INSERT INTO newer_tags (package, version, tag, absent_at)
			SELECT $1, $2, tag, (SELECT listed_at FROM tag_listings WHERE package = $1 AND version = $2) FROM unnest($3::text[]) AS tag
			ON CONFLICT DO NOTHING`, name, number, newer); err != nil {
			return err
		}
		if _, err := transaction.Exec(ctx, `
			INSERT INTO tag_listings (package, version, listed_at) VALUES ($1, $2, now() - $3::interval)
			ON CONFLICT (package, version) DO UPDATE SET listed_at = greatest(tag_listings.listed_at, excluded.listed_at)`, name, number, age); err != nil {
			return err
		}
		rows, err := transaction.Query(ctx, `SELECT tag, absent_at FROM newer_tags WHERE package = $1 AND version = $2 AND tag = ANY($3) AND absent_at IS NOT NULL`, name, number, newer)
		if err != nil {
			return err
		}
		var tag string
		var at time.Time
		_, err = pgx.ForEachRow(rows, []any{&tag, &at}, func() error {
			absent[tag] = at
			return nil
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("remember newer tags: %w", err)
	}
	return absent, nil
}
