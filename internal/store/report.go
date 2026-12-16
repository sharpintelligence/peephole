package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

// PollOK is the outcome recorded for a poll that succeeded. Any other outcome
// is the category of a failure.
const PollOK = "ok"

const outcomeLimit = 40

// PullState is a pull request as the decision log saw it at one moment: its
// newest decision recorded before then, and only the few facts a report needs.
type PullState struct {
	Repository  string
	Number      int
	Title       string
	URL         string
	FirstSeenAt time.Time
	ClosedAt    *time.Time
	DecisionID  int64
	Outcome     policy.Outcome
	Reasons     []policy.Reason
	ImageUpdate bool
	Scanned     bool
	Fixed       []facts.Advisory
}

const pullStateSelect = `
	SELECT p.repository, p.number, left(p.title, 300), left(p.url, 500), p.first_seen_at, p.closed_at,
		d.id, d.outcome, d.reasons, d.image, d.scanned, d.fixed
	FROM pull_requests p
	JOIN LATERAL (
		SELECT id, outcome, reasons,
			EXISTS (SELECT 1 FROM jsonb_array_elements(coalesce(facts->'updates', '[]'::jsonb)) u WHERE u->>'datasource' = 'docker') AS image,
			facts->'advisories' IS NOT NULL AS scanned,
			coalesce(facts #> '{advisories,fixed}', '[]'::jsonb) AS fixed
		FROM decisions
		WHERE repository = p.repository AND number = p.number AND recorded_at < %s
		ORDER BY id DESC LIMIT 1) d ON true
	WHERE %s
	ORDER BY p.repository, p.number`

// OpenAt returns the pull requests that were open at the instant, each with
// its newest decision recorded before then. Pull requests without a decision
// by then are left out.
func (s *Store) OpenAt(ctx context.Context, instant time.Time) ([]PullState, error) {
	return s.pullStates(ctx, fmt.Sprintf(pullStateSelect, "$1", "p.first_seen_at < $1 AND (p.closed_at IS NULL OR p.closed_at >= $1)"), instant)
}

// ClosedBetween returns the pull requests closed from the first instant up
// to, not including, the second, each with its newest decision recorded
// before it closed.
func (s *Store) ClosedBetween(ctx context.Context, from, to time.Time) ([]PullState, error) {
	return s.pullStates(ctx, fmt.Sprintf(pullStateSelect, "p.closed_at", "p.closed_at >= $1 AND p.closed_at < $2"), from, to)
}

func (s *Store) pullStates(ctx context.Context, query string, arguments ...any) ([]PullState, error) {
	rows, err := s.pool.Query(ctx, query, arguments...)
	if err != nil {
		return nil, fmt.Errorf("read pull requests: %w", err)
	}
	states, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (PullState, error) {
		var state PullState
		err := row.Scan(&state.Repository, &state.Number, &state.Title, &state.URL, &state.FirstSeenAt, &state.ClosedAt,
			&state.DecisionID, &state.Outcome, &state.Reasons, &state.ImageUpdate, &state.Scanned, &state.Fixed)
		return state, err
	})
	if err != nil {
		return nil, fmt.Errorf("read pull requests: %w", err)
	}
	return states, nil
}

// Activity counts what was decided during a period.
type Activity struct {
	Changes      int
	PullRequests int
}

// DecisionActivity counts, for decisions recorded from the first instant up
// to, not including, the second, the pull requests decided and the distinct
// decisions among them. A refusal that is logged again unchanged counts once.
func (s *Store) DecisionActivity(ctx context.Context, from, to time.Time) (Activity, error) {
	var activity Activity
	err := s.pool.QueryRow(ctx, `
		SELECT count(DISTINCT (repository, number, fingerprint)), count(DISTINCT (repository, number))
		FROM decisions WHERE recorded_at >= $1 AND recorded_at < $2`, from, to).Scan(&activity.Changes, &activity.PullRequests)
	if err != nil {
		return Activity{}, fmt.Errorf("count decisions: %w", err)
	}
	return activity, nil
}

// RecordPoll counts one finished poll of a repository in the hour it ended.
// outcome is PollOK or the category of the failure.
func (s *Store) RecordPoll(ctx context.Context, repository string, at time.Time, outcome string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO poll_results (repository, hour, outcome, polls, last_at) VALUES ($1, $2, left($3, $4), 1, $5)
		ON CONFLICT (repository, hour, outcome) DO UPDATE SET
			polls = poll_results.polls + 1, last_at = greatest(poll_results.last_at, excluded.last_at)`,
		repository, at.UTC().Truncate(time.Hour), clean(outcome), outcomeLimit, at)
	if err != nil {
		return fmt.Errorf("record poll: %w", err)
	}
	return nil
}

// PollHealth summarises the polls of one repository. FirstPollAt and
// LastSuccessAt are nil until a poll was recorded or succeeded, and ignore the
// window. The other fields cover polls that ended in the window.
type PollHealth struct {
	Repository       string
	FirstPollAt      *time.Time
	LastSuccessAt    *time.Time
	Successes        int
	HoursWithSuccess int
	Failures         map[string]int
}

// PollHealth summarises the polls of a repository that ended from the first
// instant up to, not including, the second.
func (s *Store) PollHealth(ctx context.Context, repository string, from, to time.Time) (PollHealth, error) {
	health := PollHealth{Repository: repository, Failures: map[string]int{}}
	err := s.pool.QueryRow(ctx, `
		SELECT min(hour), max(last_at) FILTER (WHERE outcome = $2)
		FROM poll_results WHERE repository = $1`, repository, PollOK).Scan(&health.FirstPollAt, &health.LastSuccessAt)
	if err != nil {
		return PollHealth{}, fmt.Errorf("read poll health: %w", err)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT outcome, sum(polls)::integer, count(*)::integer FROM poll_results
		WHERE repository = $1 AND hour >= $2 AND hour < $3 GROUP BY outcome`, repository, from, to)
	if err != nil {
		return PollHealth{}, fmt.Errorf("read poll health: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var outcome string
		var polls, hours int
		if err := rows.Scan(&outcome, &polls, &hours); err != nil {
			return PollHealth{}, fmt.Errorf("read poll health: %w", err)
		}
		if outcome == PollOK {
			health.Successes, health.HoursWithSuccess = polls, hours
			continue
		}
		health.Failures[outcome] = polls
	}
	if err := rows.Err(); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return PollHealth{}, fmt.Errorf("read poll health: %w", err)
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
