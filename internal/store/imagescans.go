package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/imagescan"
)

const (
	scanWantedFor    = 2 * time.Hour
	scanKeptFor      = 30 * 24 * time.Hour
	scanRefreshAfter = 24 * time.Hour
	scanFirstRetry   = 5 * time.Minute
	scanLongestRetry = 6 * time.Hour
)

// WantScan records that a scan is needed and returns what is known about it.
func (s *Store) WantScan(ctx context.Context, target imagescan.Target) (imagescan.State, error) {
	var state imagescan.State
	var report []byte
	var scannedAt *time.Time
	err := s.write(ctx, func(transaction pgx.Tx) error {
		return transaction.QueryRow(ctx, `
			INSERT INTO image_scans (image, old_digest, new_digest, platforms) VALUES ($1, $2, $3, $4)
			ON CONFLICT (image, old_digest, new_digest, platforms) DO UPDATE SET last_wanted_at = excluded.last_wanted_at
			RETURNING report, scanned_at, coalesce(failure, '')`,
			target.Image, target.OldDigest, target.NewDigest, target.Platforms).Scan(&report, &scannedAt, &state.Failure)
	})
	if err == nil && report != nil {
		state.ScannedAt = *scannedAt
		err = json.Unmarshal(report, &state.Report)
	}
	if err != nil {
		return imagescan.State{}, fmt.Errorf("want image scan: %w", err)
	}
	return state, nil
}

// ClaimScan hands out the scan that has been due longest. The next attempt is
// planned at once, later after each one, so that an image that kills its
// worker cannot keep the others waiting.
func (s *Store) ClaimScan(ctx context.Context, lifetime time.Duration) (imagescan.Job, bool, error) {
	job := imagescan.Job{Claim: rand.Text()}
	found := true
	var newest *time.Time
	err := s.write(ctx, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(ctx, `DELETE FROM image_scans WHERE last_wanted_at < clock_timestamp() - $1::interval`, scanKeptFor); err != nil {
			return err
		}
		err := transaction.QueryRow(ctx, `
			UPDATE image_scans SET attempts = attempts + 1, claim_hash = $1, claimed_until = clock_timestamp() + $2::interval,
				due_at = clock_timestamp() + $2::interval + least($3::interval * power(2, least(attempts, 20)), $4::interval)
			WHERE id = (
				SELECT id FROM image_scans WHERE due_at <= clock_timestamp() AND last_wanted_at > clock_timestamp() - $5::interval
				ORDER BY due_at, id LIMIT 1 FOR UPDATE SKIP LOCKED)
			RETURNING id, image, old_digest, new_digest, platforms, claimed_until, (report->>'database_built_at')::timestamptz`,
			hashClaim(job.Claim), lifetime, scanFirstRetry, scanLongestRetry, scanWantedFor).
			Scan(&job.ID, &job.Image, &job.OldDigest, &job.NewDigest, &job.Platforms, &job.ExpiresAt, &newest)
		if errors.Is(err, pgx.ErrNoRows) {
			found = false
			return nil
		}
		return err
	})
	if err != nil || !found {
		return imagescan.Job{}, false, wrap("claim image scan", err)
	}
	if newest != nil {
		job.DatabaseNotBefore = *newest
	}
	return job, true, nil
}

// FinishScan stores a result if it names a live claim and the exact target of
// its job, and ends the claim. A failure keeps the report of an earlier
// success, and so does a report made with an older vulnerability database.
func (s *Store) FinishScan(ctx context.Context, result imagescan.Result) (bool, error) {
	var report []byte
	if result.Report != nil {
		encoded, err := json.Marshal(result.Report)
		if err != nil {
			return false, err
		}
		report = encoded
	}
	tag, err := s.writeOnce(ctx, `
		WITH claimed AS (
			SELECT id, $8::jsonb IS NOT NULL AND (report IS NULL
				OR ($8::jsonb->>'database_built_at')::timestamptz >= (report->>'database_built_at')::timestamptz) AS better
			FROM image_scans
			WHERE id = $1 AND claim_hash = $2 AND claimed_until > clock_timestamp()
				AND image = $3 AND old_digest = $4 AND new_digest = $5 AND platforms = $6
			FOR UPDATE)
		UPDATE image_scans SET claim_hash = NULL, claimed_until = NULL,
			failure = CASE WHEN better THEN NULL WHEN $8::jsonb IS NULL THEN $7 ELSE $12 END,
			report = CASE WHEN better THEN $8::jsonb ELSE report END,
			scanned_at = CASE WHEN better THEN clock_timestamp() ELSE scanned_at END,
			attempts = CASE WHEN better THEN 0 ELSE attempts END,
			due_at = clock_timestamp() + CASE WHEN better THEN $11::interval
				ELSE least($9::interval * power(2, least(attempts - 1, 20)), $10::interval) END
		FROM claimed WHERE image_scans.id = claimed.id`,
		result.ID, hashClaim(result.Claim), result.Image, result.OldDigest, result.NewDigest, result.Platforms,
		string(result.Failure), report, scanFirstRetry, scanLongestRetry, scanRefreshAfter, string(imagescan.DatabaseOutdated))
	if err != nil {
		return false, fmt.Errorf("finish image scan: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

func hashClaim(claim string) []byte {
	sum := sha256.Sum256([]byte(claim))
	return sum[:]
}

func wrap(action string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", action, err)
}
