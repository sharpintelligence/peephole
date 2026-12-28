package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"time"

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
//
// The files of a package are recorded in the same way, each on its own, as
// there or missing. A file that was never seen there is not recorded as
// missing: that is no gap, and a lock file can name any number of files that
// do not exist.
func (s *Store) Observe(ctx context.Context, update facts.Update, answer facts.Observation) error {
	key := ledgerKey(update)
	err := s.write(ctx, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(ctx, recordAnswer, append(key, clean(cmp.Or(answer.Digest, facts.VersionMissing)), answer.Age, answer.PushedAt)...); err != nil {
			return err
		}
		if len(answer.Files) > 0 {
			if _, err := transaction.Exec(ctx, recordFiles, recordedFiles(update, answer)...); err != nil {
				return err
			}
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
		VALUES ($1, $2, $3, $4, $5, now() - $6::interval, now() - $6::interval, $7)` + seenAgain
	recordFiles = `
		INSERT INTO soak_ledger (datasource, registry, package, version, content, first_seen_at, last_seen_at)
		SELECT $1, $2, $3, file.version, file.content, now() - $6::interval, now() - $6::interval
		FROM unnest($4::text[], $5::text[]) AS file (version, content)
		WHERE file.content <> '` + facts.VersionMissing + `' OR EXISTS (
			SELECT FROM soak_ledger known
			WHERE (known.datasource, known.registry, known.package, known.version) = ($1, $2, $3, file.version)
		)
		ORDER BY file.version` + seenAgain
	seenAgain = `
		ON CONFLICT (datasource, registry, package, version, content) DO UPDATE SET
			last_seen_at = greatest(soak_ledger.last_seen_at, excluded.last_seen_at),
			pushed_at = greatest(soak_ledger.pushed_at, excluded.pushed_at),
			returned_at = CASE WHEN excluded.content <> '` + facts.VersionMissing + `' AND EXISTS (
				SELECT FROM soak_ledger gone
				WHERE (gone.datasource, gone.registry, gone.package, gone.version, gone.content) = (excluded.datasource, excluded.registry, excluded.package, excluded.version, '` + facts.VersionMissing + `')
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

// ledgerKey names the rows of the version of an update. A release on GitHub
// has one history, whether the version of its tool is written with a v or
// without: both name the same tag. In every other datasource they can be two
// versions.
func ledgerKey(update facts.Update) []any {
	version := update.NewVersion
	if update.Datasource == facts.GitHubReleases {
		version = facts.ToolVersion(version)
	}
	return []any{update.Datasource, clean(update.Registry), clean(update.Datasource.Canonical(update.Package)), clean(version)}
}

// FilesReturnedAt returns the latest time at which one of the files that a
// lock file names was seen on pypi.org again after pypi.org did not state it.
// It is zero if that never happened.
func (s *Store) FilesReturnedAt(ctx context.Context, update facts.Update) (time.Time, error) {
	var names []string
	for _, address := range update.LockedFiles {
		names = append(names, fileVersion(update, address))
	}
	rows, err := s.pool.Query(ctx, `
		SELECT version, content, first_seen_at, last_seen_at, returned_at FROM soak_ledger
		WHERE datasource = $1 AND registry = $2 AND package = $3 AND version = ANY($4)`, append(ledgerKey(update)[:3], names)...)
	if err != nil {
		return time.Time{}, fmt.Errorf("read soak ledger: %w", err)
	}
	files := map[string][]facts.LedgerEntry{}
	var name string
	var entry facts.LedgerEntry
	_, err = pgx.ForEachRow(rows, []any{&name, &entry.Content, &entry.FirstSeenAt, &entry.LastSeenAt, &entry.ReturnedAt}, func() error {
		files[name] = append(files[name], entry)
		return nil
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("read soak ledger: %w", err)
	}
	var latest time.Time
	for _, entries := range files {
		if returned := facts.SightingsIn(entries, facts.VersionPublished, "").ReturnedAt; returned.After(latest) {
			latest = returned
		}
	}
	return latest, nil
}

func recordedFiles(update facts.Update, answer facts.Observation) []any {
	var names, contents []string
	for address, there := range answer.Files {
		content := facts.VersionMissing
		if there {
			content = facts.VersionPublished
		}
		names, contents = append(names, fileVersion(update, address)), append(contents, content)
	}
	return append(ledgerKey(update)[:3], names, contents, answer.Age)
}

// fileVersion is the version under which the ledger keeps one file of a
// package. No version can have this name. The address is hashed because a lock
// file can write one that is too long for a key.
func fileVersion(update facts.Update, address string) string {
	return fmt.Sprintf("%s file sha256:%x", clean(update.NewVersion), sha256.Sum256([]byte(address)))
}
