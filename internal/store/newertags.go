package store

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	// lineKeptFor is how long a line is remembered after its last list. While an
	// open pull request has an image of the line, every poll lists it.
	lineKeptFor = 90 * 24 * time.Hour

	// maxLineTags is twice the longest line known when this was written.
	maxLineTags = 2000
)

// DateTags records which tags of the line of an update the registry listed,
// age ago. It returns what peephole saw of each before: when it last saw a list
// of this line without it, and when it first saw one with it. A tag that was in
// the first list of the line was never missing, so nobody knows how old it is.
// All tags of the line have to be given, also those that are not newer, because
// another update of the line can have a lower version. A tag of an image that
// is in another line, that of the release the version is apart from or of a
// suffix with other numbers, belongs to that line, the one an update to it
// has, and that line has to be given whole too. A line that is given only at
// some polls has gaps, so for its tags only the first list with each says
// something. Of a line that is too long nothing is recorded or returned.
func (s *Store) DateTags(ctx context.Context, update facts.Update, line []string, age time.Duration) (map[string]facts.TagDates, error) {
	seen := map[string]facts.TagDates{}
	name := clean(update.Datasource.Canonical(update.Package))
	if update.Datasource != facts.Container {
		name = string(update.Datasource) + ":" + name
	}
	own := clean(update.Line())
	lines := map[string][]string{own: nil}
	for _, tag := range line {
		of := own
		if update.Datasource == facts.Container {
			of = clean(cmp.Or(version.LineName(tag), own))
		}
		lines[of] = append(lines[of], tag)
	}
	maps.DeleteFunc(lines, func(_ string, tags []string) bool { return len(tags) > maxLineTags })
	err := s.write(ctx, func(transaction pgx.Tx) error {
		if err := forgetLines(ctx, transaction); err != nil {
			return err
		}
		for _, lineName := range slices.Sorted(maps.Keys(lines)) {
			if err := dateLine(ctx, transaction, name, lineName, lines[lineName], age, seen); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("remember the tags of a line: %w", err)
	}
	return seen, nil
}

func dateLine(ctx context.Context, transaction pgx.Tx, name, lineName string, line []string, age time.Duration, seen map[string]facts.TagDates) error {
	if _, err := transaction.Exec(ctx, `
		INSERT INTO listed_tags (package, tag, line, absent_at, first_seen_at)
		SELECT $1, tag, $2, (SELECT listed_at FROM listed_lines WHERE package = $1 AND line = $2), now() - $4::interval FROM unnest($3::text[]) AS tag
		ON CONFLICT (package, tag) DO UPDATE SET line = excluded.line WHERE listed_tags.line <> excluded.line`, name, lineName, line, age); err != nil {
		return err
	}
	if _, err := transaction.Exec(ctx, `
		DELETE FROM listed_tags WHERE package = $1 AND line = $2 AND NOT tag = ANY($3)
			AND (SELECT count(*) FROM listed_tags WHERE package = $1 AND line = $2) > $4`, name, lineName, line, maxLineTags); err != nil {
		return err
	}
	if _, err := transaction.Exec(ctx, `
		INSERT INTO listed_lines (package, line, listed_at) VALUES ($1, $2, now() - $3::interval)
		ON CONFLICT (package, line) DO UPDATE SET listed_at = greatest(listed_lines.listed_at, excluded.listed_at)`, name, lineName, age); err != nil {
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
}

// forgetLines deletes the lines that were not listed for long, with their tags.
// Lines that another replica is working on are left for the next time.
func forgetLines(ctx context.Context, transaction pgx.Tx) error {
	_, err := transaction.Exec(ctx, `
		WITH gone AS (
			DELETE FROM listed_lines WHERE (package, line) IN (
				SELECT package, line FROM listed_lines WHERE listed_at < now() - $1::interval FOR UPDATE SKIP LOCKED)
			RETURNING package, line)
		DELETE FROM listed_tags USING gone WHERE listed_tags.package = gone.package AND listed_tags.line = gone.line`, lineKeptFor)
	return err
}
