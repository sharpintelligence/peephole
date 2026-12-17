package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/merger"
)

const (
	restrictViolation = "23001"

	// SettlingTime is how long an unanswered request keeps another one from
	// being made in any case. By then doorstep has finished with it.
	SettlingTime = 5 * time.Minute
)

var (
	// ErrNotApproved means that the decision is no valid approval of the request, or not any more.
	ErrNotApproved = errors.New("the decision does not approve this merge")
	// ErrUnsettled means that an earlier request with other values has no answer yet.
	ErrUnsettled = errors.New("an earlier merge request is not settled yet")
)

// States of a merge request besides those an answer gives it.
const (
	MergeOpen      merger.State = "open"
	MergeAbandoned merger.State = "abandoned"
)

// MergeRequest is a request in the log. DecisionID is the approval behind its
// latest attempt, and Answer the one that settled it or else the latest, given
// at AnsweredAt. SentAt is the time of the latest attempt.
type MergeRequest struct {
	ID         int64
	DecisionID int64
	BaseBranch string
	Request    merger.Request
	State      merger.State
	Answer     merger.Answer
	AnsweredAt time.Time
	SentAt     time.Time
}

// mergedUpdate is what identifies an update that was merged.
type mergedUpdate struct {
	Datasource facts.Datasource `json:"datasource"`
	Package    string           `json:"package"`
	Version    string           `json:"version"`
	Digest     string           `json:"digest"`
	Files      []string         `json:"files"`
}

func identify(update facts.Update) mergedUpdate {
	return mergedUpdate{
		Datasource: update.Datasource, Package: update.Datasource.Canonical(update.Package), Version: update.NewVersion, Digest: update.NewDigest, Files: append([]string{}, update.Files...),
	}
}

// MergeAttempt is one sending of a request. Number is 1 for the first.
type MergeAttempt struct {
	RequestID int64
	Number    int
}

// AuthoriseMerge writes a request before it is sent. The database accepts it
// only if the decision is the latest of the pull request, approves exactly
// these values and has not expired, no reviewer holds the commit and the
// approving reviewer's token still counts. If the same request is open, this is
// another attempt of it. An open one with other values is given up for this one
// only if it is notMerged, which the caller has looked up, and is old enough.
func (s *Store) AuthoriseMerge(ctx context.Context, lease Lease, decisionID int64, baseBranch string, request merger.Request, updates []facts.Update, notMerged int64) (attempt MergeAttempt, err error) {
	identities := []mergedUpdate{}
	for _, update := range updates {
		identities = append(identities, identify(update))
	}
	encoded, err := encode(identities)
	if err != nil {
		return MergeAttempt{}, err
	}
	err = s.underLease(ctx, lease, func(transaction pgx.Tx) error {
		var same, settled bool
		err := transaction.QueryRow(ctx, `
			SELECT id, (head_sha, base_branch, base_sha, policy_version, migration, reason, evidence_url) = ($3, $4, $5, $6, $7::boolean, $8, $9),
				last_sent_at < clock_timestamp() - $10::interval
			FROM merge_requests WHERE repository = $1 AND number = $2 AND state = 'open' FOR UPDATE`,
			request.Repository, request.Number, request.HeadSHA, baseBranch, request.BaseSHA, request.PolicyVersion, request.Migration, request.Reason, request.EvidenceURL, SettlingTime).Scan(&attempt.RequestID, &same, &settled)
		switch {
		case err == nil && same:
			return transaction.QueryRow(ctx, `UPDATE merge_requests SET attempts = attempts + 1, decision_id = $2, last_sent_at = clock_timestamp() WHERE id = $1 RETURNING attempts`, attempt.RequestID, decisionID).Scan(&attempt.Number)
		case err == nil && (!settled || attempt.RequestID != notMerged):
			return ErrUnsettled
		case err == nil:
			if _, err := answer(ctx, transaction, attempt.RequestID, merger.Answer{State: MergeAbandoned, Message: "its values are out of date, and it was not merged"}); err != nil {
				return err
			}
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		return transaction.QueryRow(ctx, `
			INSERT INTO merge_requests (decision_id, repository, number, head_sha, base_branch, base_sha, policy_version, migration, reason, evidence_url, updates)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id, attempts`,
			decisionID, request.Repository, request.Number, request.HeadSHA, baseBranch, request.BaseSHA, request.PolicyVersion, request.Migration, request.Reason, request.EvidenceURL, encoded).Scan(&attempt.RequestID, &attempt.Number)
	})
	var refused *pgconn.PgError
	if errors.As(err, &refused) && refused.Code == restrictViolation {
		return MergeAttempt{}, fmt.Errorf("%w: %s", ErrNotApproved, refused.Message)
	}
	if err != nil {
		return MergeAttempt{}, fmt.Errorf("authorise merge: %w", err)
	}
	return attempt, nil
}

// SaveMergeAnswer adds an answer to the log and reports whether it settled the
// request. Unanswered never does. A refusal by doorstep does only for a request
// that was sent once and has no answer yet: another attempt can have merged, and
// no refusal says that it did not. It needs no lease, because the answer is true
// whoever has it.
func (s *Store) SaveMergeAnswer(ctx context.Context, id int64, given merger.Answer) (settled bool, err error) {
	err = s.write(ctx, func(transaction pgx.Tx) (err error) {
		settled, err = answer(ctx, transaction, id, given)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("save the answer to merge request %d: %w", id, err)
	}
	return settled, nil
}

func answer(ctx context.Context, transaction pgx.Tx, id int64, given merger.Answer) (settled bool, err error) {
	if given.State != merger.Unanswered {
		isProof := given.State != merger.Refused || given.Status == 0
		updated, err := transaction.Exec(ctx, `
			UPDATE merge_requests SET state = $2
			WHERE id = $1 AND state = 'open' AND ($3 OR attempts = 1 AND NOT EXISTS (SELECT 1 FROM merge_answers WHERE request_id = $1))`, id, given.State, isProof)
		if err != nil {
			return false, err
		}
		settled = updated.RowsAffected() > 0
	}
	_, err = transaction.Exec(ctx, `
		INSERT INTO merge_answers (request_id, decision_id, state, status, code, message, merge_commit_sha, merged_onto_sha, already_merged, by_somebody_else, migration)
		SELECT id, decision_id, $2, $3, $4, $5, $6, $7, $8, $9, $10 FROM merge_requests WHERE id = $1`,
		id, given.State, given.Status, given.Code, clean(given.Message), given.MergeCommit, given.MergedOnto, given.AlreadyMerged, given.BySomebodyElse, given.Migration)
	return settled, err
}

const selectMergeRequests = `
	SELECT r.id, r.decision_id, r.base_branch, r.repository, r.number, r.head_sha, r.base_sha, r.reason, r.policy_version, r.evidence_url, r.migration, r.state,
		coalesce(a.state, ''), coalesce(a.status, 0), coalesce(a.code, ''), coalesce(a.message, ''), coalesce(a.merge_commit_sha, ''), coalesce(a.merged_onto_sha, ''),
		coalesce(a.already_merged, false), coalesce(a.by_somebody_else, false), coalesce(a.migration, false), coalesce(a.answered_at, r.last_sent_at), r.last_sent_at
	FROM merge_requests r LEFT JOIN LATERAL (SELECT * FROM merge_answers WHERE request_id = r.id ORDER BY state = r.state DESC, id DESC LIMIT 1) a ON true `

func readMergeRequest(row pgx.CollectableRow) (MergeRequest, error) {
	var found MergeRequest
	request, given := &found.Request, &found.Answer
	err := row.Scan(&found.ID, &found.DecisionID, &found.BaseBranch, &request.Repository, &request.Number, &request.HeadSHA, &request.BaseSHA, &request.Reason, &request.PolicyVersion, &request.EvidenceURL, &request.Migration, &found.State,
		&given.State, &given.Status, &given.Code, &given.Message, &given.MergeCommit, &given.MergedOnto, &given.AlreadyMerged, &given.BySomebodyElse, &given.Migration, &found.AnsweredAt, &found.SentAt)
	return found, err
}

func (s *Store) mergeRequests(ctx context.Context, condition string, arguments ...any) ([]MergeRequest, error) {
	rows, err := s.pool.Query(ctx, selectMergeRequests+condition, arguments...)
	if err != nil {
		return nil, fmt.Errorf("read merge requests: %w", err)
	}
	found, err := pgx.CollectRows(rows, readMergeRequest)
	if err != nil {
		return nil, fmt.Errorf("read merge requests: %w", err)
	}
	return found, nil
}

// StandingRefusal returns the latest request for a commit that ended for
// good: merged, or refused with a code that is not in passing, even if it is not
// known whether an earlier attempt merged it. Whatever number
// the pull request had, and whatever was asked for since, it is for this commit
// on this base branch. It reports false if there is none.
func (s *Store) StandingRefusal(ctx context.Context, subject facts.Subject, passing []string) (MergeRequest, bool, error) {
	return first(s.mergeRequests(ctx, `WHERE r.repository = $1 AND r.head_sha = $2 AND r.base_branch = $3 AND (r.state IN ('merged', 'misplaced') OR (r.state = 'refused' OR r.state = 'open' AND a.state = 'refused') AND NOT (coalesce(a.code, '') = ANY ($4)))
		ORDER BY r.id DESC LIMIT 1`, subject.Repository, subject.HeadSHA, subject.BaseBranch, passing))
}

func first(found []MergeRequest, err error) (MergeRequest, bool, error) {
	if err != nil || len(found) == 0 {
		return MergeRequest{}, false, err
	}
	return found[0], true, nil
}

// LastMergeRequest returns the latest request for a pull request. It reports
// false if there is none.
func (s *Store) LastMergeRequest(ctx context.Context, subject facts.Subject) (MergeRequest, bool, error) {
	return first(s.mergeRequests(ctx, `WHERE r.repository = $1 AND r.number = $2 ORDER BY r.id DESC LIMIT 1`, subject.Repository, subject.Number))
}

// OpenMergeRequests returns the requests of a repository that have no final answer.
func (s *Store) OpenMergeRequests(ctx context.Context, repository string) ([]MergeRequest, error) {
	return s.mergeRequests(ctx, `WHERE r.repository = $1 AND r.state = 'open' ORDER BY r.id`, repository)
}

// MergedBefore returns the number of an earlier pull request through which
// the same version and content already got into one of the same files, or 0.
// Merges by somebody else do not count. If unsettled is set, it is not known yet
// whether that one was merged.
func (s *Store) MergedBefore(ctx context.Context, subject facts.Subject, update facts.Update) (number int, unsettled bool, err error) {
	wanted := identify(update)
	err = s.pool.QueryRow(ctx, `
		SELECT r.number, r.state = 'open' FROM merge_requests r CROSS JOIN LATERAL jsonb_to_recordset(r.updates) AS u(datasource text, package text, version text, digest text, files jsonb)
		WHERE r.repository = $1 AND r.number <> $2 AND r.state IN ('merged', 'misplaced', 'open')
			AND u.datasource = $3 AND u.package = $4 AND u.version = $5 AND u.digest = $6 AND u.files ?| $7::text[]
			AND NOT EXISTS (SELECT 1 FROM merge_answers a WHERE a.request_id = r.id AND a.by_somebody_else)
		ORDER BY r.state = 'open', r.id DESC LIMIT 1`,
		subject.Repository, subject.Number, string(wanted.Datasource), wanted.Package, wanted.Version, wanted.Digest, wanted.Files).Scan(&number, &unsettled)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, false, fmt.Errorf("look for an earlier merge: %w", err)
	}
	return number, unsettled, nil
}
