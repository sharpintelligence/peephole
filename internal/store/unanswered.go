package store

import (
	"context"
	"fmt"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

// Unanswered counts, as of an instant, the claims on a commit that ended
// without a verdict. One on a part of the release notes counts like any other,
// and an approval of a part starts the count again. A claim does not count if
// its review or the token of its runner ended it. It ends by itself when
// it expires or has used up its tries. One with a verdict can do neither.
func (s *Store) Unanswered(ctx context.Context, subject facts.Subject, at time.Time) (review.Unanswered, error) {
	var found review.Unanswered
	var since *time.Time
	err := s.pool.QueryRow(ctx, `
		WITH claims AS (
			SELECT c.claimed_at, c.used_at, c.voided_at, c.expires_at, c.submissions > $6 AS tried_out
			FROM review_claims c JOIN reviews r ON r.id = c.review_id JOIN pull_requests p ON p.id = r.pull_request_id
			WHERE p.repository = $1 AND p.number = $2 AND `+currentSubject+`)
		SELECT count(*), min(claimed_at) FROM claims
		WHERE (voided_at IS NULL OR tried_out OR voided_at >= expires_at)
			AND CASE WHEN tried_out THEN least(voided_at, expires_at) ELSE expires_at END <= $5
			AND claimed_at > coalesce((SELECT max(used_at) FROM claims WHERE used_at <= $5), '-infinity')`,
		subject.Repository, subject.Number, subject.HeadSHA, subject.BaseBranch, at, maxSubmissions).Scan(&found.Claims, &since)
	if err != nil {
		return review.Unanswered{}, fmt.Errorf("count claims without a verdict: %w", err)
	}
	if since != nil {
		found.Since = *since
	}
	return found, nil
}
