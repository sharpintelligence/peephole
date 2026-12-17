package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// DateTags records which tags of the line of an update the registry listed,
// age ago. It returns what peephole saw of each before: when it last saw a list
// of this line without it, and when it first saw one with it. A tag that was in
// the first list of the line was never missing, so nobody knows how old it is.
// All tags of the line have to be given, also those that are not newer, because
// another update of the line can have a lower version.
func (s *Store) DateTags(ctx context.Context, update facts.Update, line []string, age time.Duration) (map[string]facts.TagDates, error) {
	name := clean(update.Datasource.Canonical(update.Package))
	if update.Datasource != facts.Container {
		name = string(update.Datasource) + ":" + name
	}
	seen := map[string]facts.TagDates{}
	err := s.write(ctx, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(ctx, `
			INSERT INTO listed_tags (package, tag, absent_at, first_seen_at)
			SELECT $1, tag, (SELECT listed_at FROM listed_lines WHERE package = $1 AND line = $2), now() - $4::interval FROM unnest($3::text[]) AS tag
			ON CONFLICT DO NOTHING`, name, clean(update.Line()), line, age); err != nil {
			return err
		}
		if _, err := transaction.Exec(ctx, `
			INSERT INTO listed_lines (package, line, listed_at) VALUES ($1, $2, now() - $3::interval)
			ON CONFLICT (package, line) DO UPDATE SET listed_at = greatest(listed_lines.listed_at, excluded.listed_at)`, name, clean(update.Line()), age); err != nil {
			return err
		}
		rows, err := transaction.Query(ctx, `SELECT tag, absent_at, first_seen_at FROM listed_tags WHERE package = $1 AND tag = ANY($2)`, name, line)
		if err != nil {
			return err
		}
		var tag string
		var absent *time.Time
		var first time.Time
		_, err = pgx.ForEachRow(rows, []any{&tag, &absent, &first}, func() error {
			dates := facts.TagDates{FirstSeenAt: first}
			if absent != nil {
				dates.AbsentAt = *absent
			}
			seen[tag] = dates
			return nil
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("remember the tags of a line: %w", err)
	}
	return seen, nil
}
