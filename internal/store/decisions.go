package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

// Record appends a decision with its evidence to the log and returns its
// number. A refusal equal to the latest decision for the pull request is not
// repeated. An approval always is, so that the log holds the evidence and the
// expiry of every approval anyone can act on.
func (s *Store) Record(ctx context.Context, lease Lease, decision policy.Decision, snapshot facts.Snapshot, build string) (id int64, recorded bool, err error) {
	entry, err := newEntry(decision, snapshot, build)
	if err != nil {
		return 0, false, err
	}
	err = s.underLease(ctx, lease, func(transaction pgx.Tx) error {
		var latest string
		lookupErr := transaction.QueryRow(ctx, `
			SELECT id, fingerprint FROM decisions
			WHERE repository = $1 AND number = $2 ORDER BY id DESC LIMIT 1`, decision.Subject.Repository, decision.Subject.Number).Scan(&id, &latest)
		if lookupErr != nil && !errors.Is(lookupErr, pgx.ErrNoRows) {
			return lookupErr
		}
		if latest == entry.fingerprint && decision.Outcome != policy.Merge {
			return nil
		}
		recorded = true
		return transaction.QueryRow(ctx, `
			INSERT INTO decisions (repository, number, head_sha, base_branch, outcome, code_outcome, reasons, facts, verdict, model, policy_version, peephole_version, expires_at, fingerprint)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING id`,
			decision.Subject.Repository, decision.Subject.Number, decision.Subject.HeadSHA, decision.Subject.BaseBranch,
			decision.Outcome, decision.CodeOutcome, entry.reasons, entry.facts, entry.verdict, entry.model,
			decision.PolicyVersion, build, decision.ExpiresAt, entry.fingerprint).Scan(&id)
	})
	if err != nil {
		return 0, false, fmt.Errorf("record decision: %w", err)
	}
	return id, recorded, nil
}

type entry struct {
	reasons     []byte
	facts       []byte
	verdict     []byte
	model       *string
	fingerprint string
}

func newEntry(decision policy.Decision, snapshot facts.Snapshot, build string) (entry, error) {
	var encoded entry
	var err error
	if decision.Reasons == nil {
		decision.Reasons = []policy.Reason{}
	}
	if encoded.reasons, err = encode(decision.Reasons); err != nil {
		return entry{}, err
	}
	snapshot.SearchedBase = decision.SearchedBase
	if encoded.facts, err = encode(withLists(snapshot)); err != nil {
		return entry{}, err
	}
	if decision.Verdict != nil {
		model := clean(decision.Verdict.Model)
		encoded.model = &model
		if encoded.verdict, err = encode(decision.Verdict); err != nil {
			return entry{}, err
		}
	}
	decision.DecidedAt, decision.ExpiresAt = time.Time{}, nil
	comparable, err := json.Marshal(struct {
		Decision policy.Decision
		Build    string
	}{decision, build})
	if err != nil {
		return entry{}, err
	}
	sum := sha256.Sum256(comparable)
	encoded.fingerprint = hex.EncodeToString(sum[:])
	return encoded, nil
}
