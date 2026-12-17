package store

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/review"
)

// Recorded says what became of a verdict. PartsLeft says how many parts of the
// release notes still need one before the change has a verdict.
type Recorded struct {
	ExpiresAt time.Time
	PartsLeft int
}

// partApproval is a verdict on one part of the release notes that has nothing
// against the change.
type partApproval struct {
	part    string
	tokenID int64
	at      time.Time
	report  review.Report
}

type partApprovals []partApproval

func (p partApprovals) has(part string) bool {
	return slices.ContainsFunc(p, func(approval partApproval) bool { return approval.part == part })
}

func (p partApprovals) tokens() []int64 {
	tokens := []int64{}
	for _, approval := range p {
		tokens = append(tokens, approval.tokenID)
	}
	return tokens
}

// first is when the oldest approval was given, or nil if there is none.
func (p partApprovals) first() *time.Time {
	if len(p) == 0 {
		return nil
	}
	return &p[0].at
}

func partKeys(bundles []review.Bundle) ([]string, error) {
	keys := make([]string, len(bundles))
	for index, bundle := range bundles {
		key, err := bundle.PartKey()
		if err != nil {
			return nil, err
		}
		keys[index] = key
	}
	return keys, nil
}

// approvedParts returns the approvals of single parts, oldest first. Those of
// a runner whose token was revoked do not count, and neither do those older
// than a verdict may be, because the verdict would end before it began.
func approvedParts(ctx context.Context, transaction pgx.Tx, reviewID int64, lifetime time.Duration) (partApprovals, error) {
	rows, err := transaction.Query(ctx, `
		SELECT c.part, c.token_id, c.used_at, c.report FROM review_claims c JOIN api_tokens t ON t.id = c.token_id
		WHERE c.review_id = $1 AND c.report IS NOT NULL AND t.revoked_at IS NULL AND c.used_at > clock_timestamp() - $2::interval
		ORDER BY c.used_at`, reviewID, lifetime)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (partApproval, error) {
		var approval partApproval
		var document []byte
		if err := row.Scan(&approval.part, &approval.tokenID, &approval.at, &document); err != nil {
			return partApproval{}, err
		}
		return approval, json.Unmarshal(document, &approval.report)
	})
}

// approve keeps an approval of one part, or records the verdict on the change
// if it was the last part without one.
func approve(ctx context.Context, transaction pgx.Tx, claim heldClaim, report review.Report, lifetime time.Duration) (Recorded, error) {
	approved, err := approvedParts(ctx, transaction, claim.reviewID, lifetime)
	if err != nil {
		return Recorded{}, err
	}
	approved = slices.DeleteFunc(approved, func(approval partApproval) bool { return !slices.Contains(claim.parts, approval.part) })
	var recorded Recorded
	for _, part := range claim.parts {
		if part != claim.part && !approved.has(part) {
			recorded.PartsLeft++
		}
	}
	if recorded.PartsLeft > 0 {
		recorded.ExpiresAt, err = keepPart(ctx, transaction, claim, report, lifetime)
		return recorded, err
	}
	reports := make([]review.Report, 0, len(approved)+1)
	for _, approval := range approved {
		reports = append(reports, approval.report)
	}
	recorded.ExpiresAt, err = recordVerdict(ctx, transaction, claim, approved, review.Combine(append(reports, report)), lifetime)
	return recorded, err
}

// keepPart also counts the attempts of the review from zero again, because
// this one led somewhere.
func keepPart(ctx context.Context, transaction pgx.Tx, claim heldClaim, report review.Report, lifetime time.Duration) (expiresAt time.Time, err error) {
	encoded, err := encode(report)
	if err != nil {
		return time.Time{}, err
	}
	if _, err := transaction.Exec(ctx, `UPDATE reviews SET attempts = 0, last_claimed_at = NULL WHERE id = $1`, claim.reviewID); err != nil {
		return time.Time{}, err
	}
	err = transaction.QueryRow(ctx, `UPDATE review_claims SET used_at = clock_timestamp(), report = $2 WHERE id = $1 RETURNING used_at + $3::interval`,
		claim.id, encoded, lifetime).Scan(&expiresAt)
	return expiresAt, err
}
