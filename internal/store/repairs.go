package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/repair"
)

// ErrRepairEnded means that a repair was settled before.
var ErrRepairEnded = errors.New("the repair has ended")

// Repair is an order that no agent has settled yet. Attempts counts the jobs
// that came to nothing. PullRequest is 0 unless an earlier repair was proposed
// and needs another: the order then starts at the commit that it has. Pushing is the
// commit that was last about to take its place.
type Repair struct {
	ID          int64
	PullRequest int
	Pushing     string
	Order       repair.Order
	Attempts    int
	WantedAt    time.Time
}

// ProposedRepair is a commit that peephole made from the work of an agent.
// Carried is the bot's pull request, and CarriedSHA its commit, that it repairs.
type ProposedRepair struct {
	PullRequest int
	CommitSHA   string
	Carried     int
	CarriedSHA  string
}

// StandingRepair is a pull request with a repair. Leftover says why nobody
// needs it any more, and is empty while that is not known.
type StandingRepair struct {
	ID          int64
	Repository  string
	Carried     int
	PullRequest int
	Leftover    string
}

// How long what became of an update keeps the same update, which a bot gives
// the same title, from being repaired again, and how many orders it gets.
const (
	repairStands   = 14 * 24 * time.Hour
	repairRests    = 7 * 24 * time.Hour
	maxRepairs     = 5
	countedRepairs = 7 * 24 * time.Hour
	maxRounds      = 3
)

// WantRepair keeps an order. It reports false if nothing new is wanted: the
// commit has an order, a repair of the same update is proposed or was given up
// not long ago, or the update had many orders lately. A bot that only brings
// its branch up to date keeps the title, and a repair stands on its own. After
// a while a new one is made, because some titles never change. Orders for earlier
// commits of the pull request that nobody has settled are outdated.
func (s *Store) WantRepair(ctx context.Context, order repair.Order) (bool, error) {
	wanted := false
	err := s.write(ctx, func(transaction pgx.Tx) error {
		tag, err := transaction.Exec(ctx, `
			INSERT INTO repairs (repository, number, head_sha, base_branch, title, reasons)
			SELECT $1, $2, $3, $4, $5, $6
			WHERE NOT EXISTS (
				SELECT FROM repairs WHERE repository = $1 AND number = $2 AND title = $5
				AND (pull_request IS NOT NULL AND state IN ('proposed', 'wanted') AND coalesce(ended_at, wanted_at) > clock_timestamp() - $7::interval OR state = 'given-up' AND ended_at > clock_timestamp() - $8::interval)
			) AND (SELECT count(*) FROM repairs WHERE repository = $1 AND number = $2 AND title = $5 AND wanted_at > clock_timestamp() - $9::interval) < $10
			ON CONFLICT (repository, number, head_sha) WHERE state NOT IN ('leftover', 'closed') DO NOTHING`,
			order.Repository, order.Number, order.HeadSHA, order.BaseBranch, order.Title, order.Reasons, repairStands, repairRests, countedRepairs, maxRepairs)
		if err != nil {
			return err
		}
		if wanted = tag.RowsAffected() == 1; !wanted {
			return nil
		}
		_, err = transaction.Exec(ctx, `
			UPDATE repairs SET state = CASE WHEN pull_request IS NULL THEN 'outdated' ELSE 'leftover' END, detail = 'the pull request has a new commit', ended_at = clock_timestamp()
			WHERE repository = $1 AND number = $2 AND head_sha <> $3 AND state = 'wanted'`, order.Repository, order.Number, order.HeadSHA)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("want repair of %s#%d: %w", order.Repository, order.Number, err)
	}
	return wanted, nil
}

// WantedRepairs lists the orders that are not settled, the oldest first.
func (s *Store) WantedRepairs(ctx context.Context) ([]Repair, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, coalesce(pull_request, 0), pushing_sha, repository, number, CASE WHEN pull_request IS NULL THEN head_sha ELSE commit_sha END, base_branch, title, reasons, attempts, wanted_at FROM repairs WHERE state = 'wanted' ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list repairs: %w", err)
	}
	wanted, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (found Repair, err error) {
		order := &found.Order
		err = row.Scan(&found.ID, &found.PullRequest, &found.Pushing, &order.Repository, &order.Number, &order.HeadSHA, &order.BaseBranch, &order.Title, &order.Reasons, &found.Attempts, &found.WantedAt)
		return found, err
	})
	if err != nil {
		return nil, fmt.Errorf("list repairs: %w", err)
	}
	return wanted, nil
}

// RepairAgain wants another repair of a proposed one, on the same pull request.
// It reports false if that is wanted already or there were enough of them.
func (s *Store) RepairAgain(ctx context.Context, repository string, pullRequest int, commitSHA string, reasons []string) (bool, error) {
	wanted := false
	err := s.write(ctx, func(transaction pgx.Tx) error {
		tag, err := transaction.Exec(ctx, `
			UPDATE repairs SET state = 'wanted', rounds = rounds + 1, failures = 0, reasons = $4, wanted_at = clock_timestamp(), ended_at = NULL
			WHERE repository = $1 AND pull_request = $2 AND commit_sha = $3 AND state = 'proposed' AND rounds < $5`, repository, pullRequest, commitSHA, reasons, maxRounds)
		wanted = tag.RowsAffected() == 1
		return err
	})
	if err != nil {
		return false, fmt.Errorf("want another repair of %s#%d: %w", repository, pullRequest, err)
	}
	return wanted, nil
}

// enough ends a repair that no job improved: one without a pull request is
// given up, and one that has one stays as it is, but gets no other job.
const enough = `CASE WHEN pull_request IS NULL THEN 'given-up' ELSE 'proposed' END`

// RepairFailed counts a job that came to nothing and ends the repair once
// there were limit of them in each round. It reports whether it did.
func (s *Store) RepairFailed(ctx context.Context, id int64, attempt int, detail string, limit int) (gaveUp bool, err error) {
	err = s.write(ctx, func(transaction pgx.Tx) error {
		err := transaction.QueryRow(ctx, `
			UPDATE repairs SET attempts = attempts + 1, failures = failures + 1, detail = $3,
				state = CASE WHEN failures + 1 >= $4 THEN `+enough+` ELSE state END,
				rounds = CASE WHEN failures + 1 >= $4 THEN $5 ELSE rounds END,
				ended_at = CASE WHEN failures + 1 >= $4 THEN clock_timestamp() END
			WHERE id = $1 AND state = 'wanted' AND attempts = $2 RETURNING state <> 'wanted'`, id, attempt, detail, limit, maxRounds).Scan(&gaveUp)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRepairEnded
		}
		return err
	})
	if err != nil {
		return false, fmt.Errorf("count failed repair %d: %w", id, err)
	}
	return gaveUp, nil
}

// OutdateRepair ends a repair that nobody needs any more. One that has a pull
// request keeps it, until the bot's is closed, and gets no other job.
func (s *Store) OutdateRepair(ctx context.Context, id int64, detail string) error {
	return s.endRepair(ctx, id, `state = CASE WHEN pull_request IS NULL THEN 'outdated' ELSE 'proposed' END, rounds = $3, detail = $2`, detail, maxRounds)
}

// RepairPushing records a commit before the branch of the repair gets it.
func (s *Store) RepairPushing(ctx context.Context, id int64, commitSHA string) error {
	err := s.write(ctx, func(transaction pgx.Tx) error {
		tag, err := transaction.Exec(ctx, `UPDATE repairs SET pushing_sha = $2 WHERE id = $1 AND state = 'wanted'`, id, commitSHA)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrRepairEnded
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("record commit of repair %d: %w", id, err)
	}
	return nil
}

// GiveUpRepair ends a repair that an agent says cannot be done.
func (s *Store) GiveUpRepair(ctx context.Context, id int64, detail string) error {
	return s.endRepair(ctx, id, `state = `+enough+`, rounds = $3, detail = $2, attempts = attempts + 1`, detail, maxRounds)
}

// RepairProposed records the pull request with the repaired update.
func (s *Store) RepairProposed(ctx context.Context, id int64, pullRequest int, commitSHA, summary string) error {
	return s.endRepair(ctx, id, `state = 'proposed', detail = $2, attempts = attempts + 1, pull_request = $3, commit_sha = $4, pushing_sha = ''`, summary, pullRequest, commitSHA)
}

func (s *Store) endRepair(ctx context.Context, id int64, change string, values ...any) error {
	err := s.write(ctx, func(transaction pgx.Tx) error {
		tag, err := transaction.Exec(ctx, `UPDATE repairs SET `+change+`, ended_at = clock_timestamp() WHERE id = $1 AND state = 'wanted'`, append([]any{id}, values...)...)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrRepairEnded
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("end repair %d: %w", id, err)
	}
	return nil
}

// RepairAt returns what peephole recorded about a commit at the head of a pull
// request, and false if it did not make that commit for that pull request.
func (s *Store) RepairAt(ctx context.Context, repository string, pullRequest int, commitSHA string) (ProposedRepair, bool, error) {
	found := ProposedRepair{PullRequest: pullRequest, CommitSHA: commitSHA}
	err := s.pool.QueryRow(ctx, `SELECT number, head_sha FROM repairs WHERE repository = $1 AND pull_request = $2 AND commit_sha = $3 AND state IN ('proposed', 'wanted')`, repository, pullRequest, commitSHA).
		Scan(&found.Carried, &found.CarriedSHA)
	if errors.Is(err, pgx.ErrNoRows) {
		return ProposedRepair{}, false, nil
	}
	if err != nil {
		return ProposedRepair{}, false, fmt.Errorf("read repair: %w", err)
	}
	return found, true, nil
}

// StandingRepairs lists the repairs whose pull request peephole has not closed
// or seen closed, the oldest first.
func (s *Store) StandingRepairs(ctx context.Context) ([]StandingRepair, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, repository, number, pull_request, CASE
			WHEN state = 'leftover' THEN detail
			WHEN EXISTS (SELECT FROM repairs later WHERE later.repository = repairs.repository AND later.number = repairs.number AND later.state = 'proposed' AND later.id > repairs.id)
				THEN 'a newer version of the update was repaired' ELSE '' END
		FROM repairs WHERE pull_request IS NOT NULL AND state IN ('proposed', 'wanted', 'leftover') ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list proposed repairs: %w", err)
	}
	standing, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (found StandingRepair, err error) {
		err = row.Scan(&found.ID, &found.Repository, &found.Carried, &found.PullRequest, &found.Leftover)
		return found, err
	})
	if err != nil {
		return nil, fmt.Errorf("list proposed repairs: %w", err)
	}
	return standing, nil
}

// LeaveRepair says why a proposed commit is of no more use. It no longer
// counts as peephole's work, and the next commit of the bot can be repaired.
func (s *Store) LeaveRepair(ctx context.Context, repository string, pullRequest int, commitSHA, reason string) error {
	err := s.write(ctx, func(transaction pgx.Tx) error {
		_, err := transaction.Exec(ctx, `UPDATE repairs SET state = 'leftover', detail = $4, ended_at = clock_timestamp() WHERE repository = $1 AND pull_request = $2 AND commit_sha = $3 AND state IN ('proposed', 'wanted')`, repository, pullRequest, commitSHA, reason)
		return err
	})
	if err != nil {
		return fmt.Errorf("leave repair %s#%d: %w", repository, pullRequest, err)
	}
	return nil
}

// RepairClosed ends the work on a repair whose pull request is not open.
func (s *Store) RepairClosed(ctx context.Context, id int64) error {
	err := s.write(ctx, func(transaction pgx.Tx) error {
		_, err := transaction.Exec(ctx, `UPDATE repairs SET state = 'closed', ended_at = clock_timestamp() WHERE id = $1 AND pull_request IS NOT NULL AND state IN ('proposed', 'wanted', 'leftover')`, id)
		return err
	})
	if err != nil {
		return fmt.Errorf("close repair %d: %w", id, err)
	}
	return nil
}
