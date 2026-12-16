package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

// LoggedDecision is one entry of the decision log with the facts it rests on.
type LoggedDecision struct {
	ID          int64
	RecordedAt  time.Time
	Repository  string
	Number      int
	HeadSHA     string
	Outcome     policy.Outcome
	CodeOutcome policy.Outcome
	Reasons     []policy.Reason
	Snapshot    facts.Snapshot
}

// PullRequestState is what the database remembers about a pull request.
type PullRequestState struct {
	Repository  string
	Number      int
	Title       string
	URL         string
	Open        bool
	FirstSeenAt time.Time
	LastSeenAt  time.Time
}

// PollHealth summarises the polls of one repository. Successes, Failures and
// LastFailure cover only the window asked for; LastSuccessAt is nil until a
// poll has ever succeeded.
type PollHealth struct {
	Repository    string
	LastSuccessAt *time.Time
	Successes     int
	Failures      int
	LastFailureAt *time.Time
	LastFailure   string
}

const decisionColumns = `id, recorded_at, repository, number, head_sha, outcome, code_outcome, reasons, facts`

// LatestDecisions returns, for every pull request, the newest decision
// recorded at or before asOf.
func (s *Store) LatestDecisions(ctx context.Context, asOf time.Time) ([]LoggedDecision, error) {
	return s.decisions(ctx, `
		SELECT DISTINCT ON (repository, number) `+decisionColumns+`
		FROM decisions WHERE recorded_at <= $1 ORDER BY repository, number, id DESC`, asOf)
}

// DecisionsBetween returns every decision recorded from the first moment up
// to, not including, the second, oldest first.
func (s *Store) DecisionsBetween(ctx context.Context, from, to time.Time) ([]LoggedDecision, error) {
	return s.decisions(ctx, `
		SELECT `+decisionColumns+` FROM decisions
		WHERE recorded_at >= $1 AND recorded_at < $2 ORDER BY id`, from, to)
}

func (s *Store) decisions(ctx context.Context, query string, arguments ...any) ([]LoggedDecision, error) {
	rows, err := s.pool.Query(ctx, query, arguments...)
	if err != nil {
		return nil, fmt.Errorf("read decisions: %w", err)
	}
	logged, err := pgx.CollectRows(rows, scanDecision)
	if err != nil {
		return nil, fmt.Errorf("read decisions: %w", err)
	}
	return logged, nil
}

func scanDecision(row pgx.CollectableRow) (LoggedDecision, error) {
	var decision LoggedDecision
	var reasons, snapshot []byte
	if err := row.Scan(&decision.ID, &decision.RecordedAt, &decision.Repository, &decision.Number, &decision.HeadSHA,
		&decision.Outcome, &decision.CodeOutcome, &reasons, &snapshot); err != nil {
		return LoggedDecision{}, err
	}
	if err := json.Unmarshal(reasons, &decision.Reasons); err != nil {
		return LoggedDecision{}, fmt.Errorf("decision %d: reasons: %w", decision.ID, err)
	}
	if err := json.Unmarshal(snapshot, &decision.Snapshot); err != nil {
		return LoggedDecision{}, fmt.Errorf("decision %d: facts: %w", decision.ID, err)
	}
	return decision, nil
}

// PullRequests returns every pull request peephole has ever seen.
func (s *Store) PullRequests(ctx context.Context) ([]PullRequestState, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT repository, number, title, url, open, first_seen_at, last_seen_at
		FROM pull_requests ORDER BY repository, number`)
	if err != nil {
		return nil, fmt.Errorf("read pull requests: %w", err)
	}
	pulls, err := pgx.CollectRows(rows, pgx.RowToStructByPos[PullRequestState])
	if err != nil {
		return nil, fmt.Errorf("read pull requests: %w", err)
	}
	return pulls, nil
}

// RecordPoll counts one finished poll of a repository in the hour it ended.
// failure is empty for a poll that succeeded.
func (s *Store) RecordPoll(ctx context.Context, repository string, at time.Time, failure string) error {
	succeeded := failure == ""
	_, err := s.pool.Exec(ctx, `
		INSERT INTO poll_results (repository, hour, successes, failures, last_success_at, last_failure_at, last_failure)
		VALUES ($1, date_trunc('hour', $2::timestamptz), $3, $4, $5, $6, $7)
		ON CONFLICT (repository, hour) DO UPDATE SET
			successes = poll_results.successes + excluded.successes,
			failures = poll_results.failures + excluded.failures,
			last_success_at = coalesce(excluded.last_success_at, poll_results.last_success_at),
			last_failure_at = coalesce(excluded.last_failure_at, poll_results.last_failure_at),
			last_failure = coalesce(excluded.last_failure, poll_results.last_failure)`,
		repository, at, boolCount(succeeded), boolCount(!succeeded),
		onlyIf(succeeded, at), onlyIf(!succeeded, at), onlyIf(!succeeded, clean(failure)))
	if err != nil {
		return fmt.Errorf("record poll: %w", err)
	}
	return nil
}

func boolCount(set bool) int {
	if set {
		return 1
	}
	return 0
}

func onlyIf[Value any](condition bool, value Value) *Value {
	if !condition {
		return nil
	}
	return &value
}

// PollHealth summarises the polls of a repository, counting those that ended
// from the first moment up to, not including, the second.
func (s *Store) PollHealth(ctx context.Context, repository string, from, to time.Time) (PollHealth, error) {
	health := PollHealth{Repository: repository}
	err := s.pool.QueryRow(ctx, `
		SELECT max(last_success_at),
			coalesce(sum(successes) FILTER (WHERE hour >= $2 AND hour < $3), 0)::integer,
			coalesce(sum(failures) FILTER (WHERE hour >= $2 AND hour < $3), 0)::integer
		FROM poll_results WHERE repository = $1`, repository, from, to).Scan(&health.LastSuccessAt, &health.Successes, &health.Failures)
	if err != nil {
		return PollHealth{}, fmt.Errorf("read poll health: %w", err)
	}
	var message *string
	err = s.pool.QueryRow(ctx, `
		SELECT last_failure_at, last_failure FROM poll_results
		WHERE repository = $1 AND hour >= $2 AND hour < $3 AND last_failure_at IS NOT NULL
		ORDER BY last_failure_at DESC LIMIT 1`, repository, from, to).Scan(&health.LastFailureAt, &message)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return PollHealth{}, fmt.Errorf("read poll health: %w", err)
	}
	if message != nil {
		health.LastFailure = *message
	}
	return health, nil
}

// Held reports whether a lease with this name has not yet expired, without claiming it.
func (s *Store) Held(ctx context.Context, name string) (bool, error) {
	var held bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM leases WHERE name = $1 AND expires_at > clock_timestamp())`, name).Scan(&held)
	if err != nil {
		return false, fmt.Errorf("read lease %s: %w", name, err)
	}
	return held, nil
}
