package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/repair"
)

// ErrRepairEnded means that a repair was settled before.
var ErrRepairEnded = errors.New("the repair has ended")

// Repair is an order that no agent has settled yet. Attempts counts the jobs
// that came to nothing.
type Repair struct {
	ID       int64
	Order    repair.Order
	Attempts int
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
	CarriedSHA  string
	PullRequest int
	Leftover    string
}

// WantRepair keeps an order, once for each commit of a pull request. It reports
// false if there is one already, whatever became of it, and while a repair of
// the same update is proposed: a bot that only brings its branch up to date
// keeps the title, and the repair stands on its own. Orders for earlier
// commits of the pull request that nobody has settled are outdated.
func (s *Store) WantRepair(ctx context.Context, order repair.Order) (bool, error) {
	wanted := false
	err := s.write(ctx, func(transaction pgx.Tx) error {
		tag, err := transaction.Exec(ctx, `
			INSERT INTO repairs (repository, number, head_sha, base_branch, title, reasons)
			SELECT $1, $2, $3, $4, $5, $6 WHERE NOT EXISTS (SELECT FROM repairs WHERE repository = $1 AND number = $2 AND title = $5 AND state = 'proposed')
			ON CONFLICT (repository, number, head_sha) DO NOTHING`, order.Repository, order.Number, order.HeadSHA, order.BaseBranch, order.Title, order.Reasons)
		if err != nil {
			return err
		}
		if wanted = tag.RowsAffected() == 1; !wanted {
			return nil
		}
		_, err = transaction.Exec(ctx, `
			UPDATE repairs SET state = 'outdated', detail = 'the pull request has a new commit', ended_at = clock_timestamp()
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
	rows, err := s.pool.Query(ctx, `SELECT id, repository, number, head_sha, base_branch, title, reasons, attempts FROM repairs WHERE state = 'wanted' ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list repairs: %w", err)
	}
	wanted, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (found Repair, err error) {
		order := &found.Order
		err = row.Scan(&found.ID, &order.Repository, &order.Number, &order.HeadSHA, &order.BaseBranch, &order.Title, &order.Reasons, &found.Attempts)
		return found, err
	})
	if err != nil {
		return nil, fmt.Errorf("list repairs: %w", err)
	}
	return wanted, nil
}

// RepairFailed counts a job that came to nothing and gives the repair up once
// there were limit of them. It reports whether it did.
func (s *Store) RepairFailed(ctx context.Context, id int64, attempt int, detail string, limit int) (gaveUp bool, err error) {
	err = s.write(ctx, func(transaction pgx.Tx) error {
		err := transaction.QueryRow(ctx, `
			UPDATE repairs SET attempts = attempts + 1, detail = $3,
				state = CASE WHEN attempts + 1 >= $4 THEN 'given-up' ELSE state END,
				ended_at = CASE WHEN attempts + 1 >= $4 THEN clock_timestamp() END
			WHERE id = $1 AND state = 'wanted' AND attempts = $2 RETURNING state = 'given-up'`, id, attempt, detail, limit).Scan(&gaveUp)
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

// OutdateRepair ends a repair that nobody needs any more.
func (s *Store) OutdateRepair(ctx context.Context, id int64, detail string) error {
	return s.endRepair(ctx, id, `state = 'outdated', detail = $2`, detail)
}

// GiveUpRepair ends a repair that an agent says cannot be done.
func (s *Store) GiveUpRepair(ctx context.Context, id int64, detail string) error {
	return s.endRepair(ctx, id, `state = 'given-up', detail = $2, attempts = attempts + 1`, detail)
}

// RepairProposed records the pull request with the repaired update.
func (s *Store) RepairProposed(ctx context.Context, id int64, pullRequest int, commitSHA, summary string) error {
	return s.endRepair(ctx, id, `state = 'proposed', detail = $2, attempts = attempts + 1, pull_request = $3, commit_sha = $4`, summary, pullRequest, commitSHA)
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
	err := s.pool.QueryRow(ctx, `SELECT number, head_sha FROM repairs WHERE repository = $1 AND pull_request = $2 AND commit_sha = $3 AND state = 'proposed'`, repository, pullRequest, commitSHA).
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
		SELECT id, repository, number, head_sha, pull_request, CASE
			WHEN state = 'leftover' THEN detail
			WHEN EXISTS (SELECT FROM repairs later WHERE later.repository = repairs.repository AND later.number = repairs.number AND later.state = 'proposed' AND later.id > repairs.id)
				THEN 'a newer version of the update was repaired' ELSE '' END
		FROM repairs WHERE state IN ('proposed', 'leftover') ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list proposed repairs: %w", err)
	}
	standing, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (found StandingRepair, err error) {
		err = row.Scan(&found.ID, &found.Repository, &found.Carried, &found.CarriedSHA, &found.PullRequest, &found.Leftover)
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
		_, err := transaction.Exec(ctx, `UPDATE repairs SET state = 'leftover', detail = $4 WHERE repository = $1 AND pull_request = $2 AND commit_sha = $3 AND state = 'proposed'`, repository, pullRequest, commitSHA, reason)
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
		_, err := transaction.Exec(ctx, `UPDATE repairs SET state = 'closed' WHERE id = $1 AND state IN ('proposed', 'leftover')`, id)
		return err
	})
	if err != nil {
		return fmt.Errorf("close repair %d: %w", id, err)
	}
	return nil
}
