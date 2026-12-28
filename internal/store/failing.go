package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

// NoteFailures records which steps failed when the facts of a commit were
// gathered, and returns since when at least one has failed every time. No
// failed step ends that. The causes stay as they were first described while the
// same steps fail, for as long as policy.FailuresPass, so that an error with
// another wording each time is no news.
func (s *Store) NoteFailures(ctx context.Context, lease Lease, subject facts.Subject, failed []facts.FailedStep, at time.Time) (facts.Failing, error) {
	failing := facts.Failing{Since: at, Steps: failed}
	err := s.underLease(ctx, lease, func(transaction pgx.Tx) error {
		if len(failed) == 0 {
			failing = facts.Failing{}
			_, err := transaction.Exec(ctx, `DELETE FROM failing_examinations WHERE repository = $1 AND number = $2`, subject.Repository, subject.Number)
			return err
		}
		steps, causes := columnsOf(failed)
		describedAt := at
		var knownSince, knownAt time.Time
		var knownSteps, knownCauses []string
		err := transaction.QueryRow(ctx, `
			SELECT failing_since, described_at, steps, causes FROM failing_examinations
			WHERE repository = $1 AND number = $2 AND head_sha = $3 AND base_branch = $4`,
			subject.Repository, subject.Number, subject.HeadSHA, subject.BaseBranch).Scan(&knownSince, &knownAt, &knownSteps, &knownCauses)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return err
		default:
			failing.Since = knownSince
			describedAt = latest(at, knownSince)
			if slices.Equal(steps, knownSteps) && at.Sub(knownAt) <= policy.FailuresPass {
				describedAt, causes = knownAt, knownCauses
			}
		}
		failing.Steps = make([]facts.FailedStep, len(steps))
		for index := range steps {
			failing.Steps[index] = facts.FailedStep{Step: steps[index], Cause: causes[index]}
		}
		_, err = transaction.Exec(ctx, `
			INSERT INTO failing_examinations (repository, number, head_sha, base_branch, failing_since, described_at, steps, causes)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (repository, number) DO UPDATE SET head_sha = excluded.head_sha, base_branch = excluded.base_branch,
				failing_since = excluded.failing_since, described_at = excluded.described_at, steps = excluded.steps, causes = excluded.causes`,
			subject.Repository, subject.Number, subject.HeadSHA, subject.BaseBranch, failing.Since, describedAt, steps, causes)
		return err
	})
	if err != nil {
		return facts.Failing{}, fmt.Errorf("note failed steps: %w", err)
	}
	return failing, nil
}

func columnsOf(failed []facts.FailedStep) (steps, causes []string) {
	for _, step := range failed {
		steps, causes = append(steps, clean(step.Step)), append(causes, clean(step.Cause))
	}
	return steps, causes
}

func latest(first, second time.Time) time.Time {
	if second.After(first) {
		return second
	}
	return first
}
