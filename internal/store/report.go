package store

import (
	"context"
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
	HeadSHA     string
	BaseBranch  string
	Outcome     policy.Outcome
	Reasons     []policy.Reason
	Scans       []UpdateScan
}

// UpdateScan is what the advisory scan says about one image or Go module
// update of a pull request. Scanned is false when there is no entry for the
// update, or when the entry says why it could not be scanned. Fixed is what
// the scanner reports, information and not proof. Lost and NotJudged count
// what disappeared from the image and what the scanner could not establish.
type UpdateScan struct {
	Datasource string           `json:"datasource"`
	Package    string           `json:"package"`
	Scanned    bool             `json:"scanned"`
	Unscanned  string           `json:"unscanned"`
	Fixed      []facts.Advisory `json:"fixed"`
	Lost       int              `json:"lost"`
	NotJudged  int              `json:"not_judged"`
}

const pullStateSelect = `
	SELECT p.repository, p.number, left(p.title, 300), left(p.url, 500), p.first_seen_at, p.closed_at,
		d.id, d.head_sha, d.base_branch, d.outcome, d.reasons, d.scans
	FROM pull_requests p
	JOIN LATERAL (
		SELECT id, head_sha, base_branch, outcome, reasons,
			coalesce((
				SELECT jsonb_agg(jsonb_build_object(
					'datasource', u->>'datasource', 'package', u->>'package',
					'scanned', m.e IS NOT NULL AND coalesce(m.e->>'unscanned', '') = '',
					'unscanned', coalesce(m.e->>'unscanned', ''),
					'fixed', CASE WHEN jsonb_typeof(m.e->'fixed') = 'array' THEN m.e->'fixed' ELSE '[]'::jsonb END,
					'lost', CASE WHEN jsonb_typeof(m.e->'lost') = 'array' THEN jsonb_array_length(m.e->'lost') ELSE 0 END,
					'not_judged', CASE WHEN jsonb_typeof(m.e->'not_judged') = 'array' THEN jsonb_array_length(m.e->'not_judged') ELSE 0 END))
				FROM jsonb_array_elements(CASE WHEN jsonb_typeof(facts->'updates') = 'array' THEN facts->'updates' ELSE '[]'::jsonb END) u
				LEFT JOIN LATERAL (
					SELECT x AS e FROM jsonb_array_elements(CASE WHEN jsonb_typeof(facts #> '{advisories,updates}') = 'array' THEN facts #> '{advisories,updates}' ELSE '[]'::jsonb END) x
					WHERE x->'update'->>'datasource' = u->>'datasource' AND x->'update'->>'package' = u->>'package' LIMIT 1) m ON true
				WHERE u->>'datasource' IN ('docker', 'go')), '[]'::jsonb) AS scans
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
			&state.DecisionID, &state.HeadSHA, &state.BaseBranch, &state.Outcome, &state.Reasons, &state.Scans)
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

// DecisionActivity counts the decisions recorded from the first instant up
// to, not including, the second that differ from the decision before them
// for the same pull request, and the pull requests they belong to. The
// decision before the period is the starting point, so an approval that is
// logged again unchanged counts for nothing.
func (s *Store) DecisionActivity(ctx context.Context, repositories []string, from, to time.Time) (Activity, error) {
	var activity Activity
	err := s.pool.QueryRow(ctx, `
		WITH starting AS (
			SELECT DISTINCT ON (repository, number) id FROM decisions
			WHERE recorded_at < $1 AND repository = ANY ($3) ORDER BY repository, number, id DESC),
		scoped AS (
			SELECT repository, number, fingerprint, recorded_at,
				lag(fingerprint) OVER (PARTITION BY repository, number ORDER BY id) AS previous
			FROM decisions
			WHERE repository = ANY ($3) AND ((recorded_at >= $1 AND recorded_at < $2) OR id IN (SELECT id FROM starting))),
		differing AS (
			SELECT repository, number FROM scoped
			WHERE recorded_at >= $1 AND recorded_at < $2 AND previous IS DISTINCT FROM fingerprint)
		SELECT count(*)::integer, count(DISTINCT (repository, number))::integer FROM differing`, from, to, repositories).Scan(&activity.Changes, &activity.PullRequests)
	if err != nil {
		return Activity{}, fmt.Errorf("count decisions: %w", err)
	}
	return activity, nil
}

// RecordPoll counts one finished poll of a repository in the hour it ended.
// outcome is PollOK or the category of the failure.
func (s *Store) RecordPoll(ctx context.Context, repository string, at time.Time, outcome string) error {
	_, err := s.writeOnce(ctx, `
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
// window. The other fields cover the window, which starts at the later of the
// first instant asked for and the first poll: its length in hours, the hours
// with a successful poll, and the longest run of hours without one.
type PollHealth struct {
	Repository       string
	FirstPollAt      *time.Time
	LastSuccessAt    *time.Time
	Successes        int
	WindowHours      int
	HoursWithSuccess int
	LongestGapHours  int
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
		SELECT outcome, sum(polls)::integer FROM poll_results
		WHERE repository = $1 AND hour >= $2 AND hour < $3 GROUP BY outcome`, repository, from, to)
	if err != nil {
		return PollHealth{}, fmt.Errorf("read poll health: %w", err)
	}
	counts, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct {
		Outcome string
		Polls   int
	}])
	if err != nil {
		return PollHealth{}, fmt.Errorf("read poll health: %w", err)
	}
	for _, count := range counts {
		if count.Outcome == PollOK {
			health.Successes = count.Polls
			continue
		}
		health.Failures[count.Outcome] = count.Polls
	}
	if health.FirstPollAt == nil {
		return health, nil
	}
	hours, err := s.successHours(ctx, repository, from, to)
	if err != nil {
		return PollHealth{}, err
	}
	health.WindowHours, health.HoursWithSuccess, health.LongestGapHours = hourStatistics(hours, from, *health.FirstPollAt, to)
	return health, nil
}

func (s *Store) successHours(ctx context.Context, repository string, from, to time.Time) ([]time.Time, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT hour FROM poll_results WHERE repository = $1 AND outcome = $2 AND hour >= $3 AND hour < $4 ORDER BY hour`, repository, PollOK, from, to)
	if err != nil {
		return nil, fmt.Errorf("read poll health: %w", err)
	}
	hours, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		return nil, fmt.Errorf("read poll health: %w", err)
	}
	return hours, nil
}

func hourStatistics(successes []time.Time, from, firstPoll, to time.Time) (window, withSuccess, longestGap int) {
	start := from.UTC().Truncate(time.Hour)
	if firstPoll.After(start) {
		start = firstPoll.UTC().Truncate(time.Hour)
	}
	end := to.UTC().Truncate(time.Hour)
	if end.Before(to) {
		end = end.Add(time.Hour)
	}
	if !end.After(start) {
		return 0, 0, 0
	}
	window = int(end.Sub(start) / time.Hour)
	previous := start.Add(-time.Hour)
	for _, hour := range successes {
		if hour.Before(start) {
			continue
		}
		withSuccess++
		longestGap = max(longestGap, int(hour.Sub(previous)/time.Hour)-1)
		previous = hour
	}
	longestGap = max(longestGap, int(end.Sub(previous)/time.Hour)-1)
	return window, withSuccess, longestGap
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
