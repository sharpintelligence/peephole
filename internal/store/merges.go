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

	// settlingTime is how long an unanswered request keeps another one from
	// being made. By then doorstep has found out itself what became of it.
	settlingTime = "5 minutes"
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
// latest attempt, and Answer the latest answer, given at AnsweredAt.
type MergeRequest struct {
	ID         int64
	DecisionID int64
	BaseBranch string
	Request    merger.Request
	State      merger.State
	Answer     merger.Answer
	AnsweredAt time.Time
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

// AuthoriseMerge writes a request before it is sent. The database accepts it
// only if the decision is the latest of the pull request, approves exactly
// these values and has not expired, and no reviewer holds the commit. If the
// same request is open, this is another attempt of it.
func (s *Store) AuthoriseMerge(ctx context.Context, lease Lease, decisionID int64, baseBranch string, request merger.Request, updates []facts.Update) (id int64, err error) {
	identities := []mergedUpdate{}
	for _, update := range updates {
		identities = append(identities, identify(update))
	}
	encoded, err := encode(identities)
	if err != nil {
		return 0, err
	}
	err = s.underLease(ctx, lease, func(transaction pgx.Tx) error {
		var same, settled bool
		err := transaction.QueryRow(ctx, `
			SELECT id, (head_sha, base_branch, base_sha, policy_version, migration, reason, evidence_url) = ($3, $4, $5, $6, $7::boolean, $8, $9),
				last_sent_at < clock_timestamp() - $10::interval
			FROM merge_requests WHERE repository = $1 AND number = $2 AND state = 'open' FOR UPDATE`,
			request.Repository, request.Number, request.HeadSHA, baseBranch, request.BaseSHA, request.PolicyVersion, request.Migration, request.Reason, request.EvidenceURL, settlingTime).Scan(&id, &same, &settled)
		switch {
		case err == nil && same:
			_, err = transaction.Exec(ctx, `UPDATE merge_requests SET attempts = attempts + 1, decision_id = $2, last_sent_at = clock_timestamp() WHERE id = $1`, id, decisionID)
			return err
		case err == nil && !settled:
			return ErrUnsettled
		case err == nil:
			if err := answer(ctx, transaction, id, merger.Answer{State: MergeAbandoned, Message: "its values are out of date"}); err != nil {
				return err
			}
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		return transaction.QueryRow(ctx, `
			INSERT INTO merge_requests (decision_id, repository, number, head_sha, base_branch, base_sha, policy_version, migration, reason, evidence_url, updates)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id`,
			decisionID, request.Repository, request.Number, request.HeadSHA, baseBranch, request.BaseSHA, request.PolicyVersion, request.Migration, request.Reason, request.EvidenceURL, encoded).Scan(&id)
	})
	var refused *pgconn.PgError
	if errors.As(err, &refused) && refused.Code == restrictViolation {
		return 0, fmt.Errorf("%w: %s", ErrNotApproved, refused.Message)
	}
	if err != nil {
		return 0, fmt.Errorf("authorise merge: %w", err)
	}
	return id, nil
}

// SaveMergeAnswer adds an answer to the log. Any but Unanswered settles the
// request. It needs no lease, because the answer is true whoever has it.
func (s *Store) SaveMergeAnswer(ctx context.Context, id int64, given merger.Answer) error {
	if err := s.write(ctx, func(transaction pgx.Tx) error { return answer(ctx, transaction, id, given) }); err != nil {
		return fmt.Errorf("save the answer to merge request %d: %w", id, err)
	}
	return nil
}

func answer(ctx context.Context, transaction pgx.Tx, id int64, given merger.Answer) error {
	if given.State != merger.Unanswered {
		if _, err := transaction.Exec(ctx, `UPDATE merge_requests SET state = $2 WHERE id = $1 AND state = 'open'`, id, given.State); err != nil {
			return err
		}
	}
	_, err := transaction.Exec(ctx, `
		INSERT INTO merge_answers (request_id, decision_id, state, status, code, message, merge_commit_sha, merged_onto_sha, already_merged, migration)
		SELECT id, decision_id, $2, $3, $4, $5, $6, $7, $8, $9 FROM merge_requests WHERE id = $1`,
		id, given.State, given.Status, given.Code, clean(given.Message), given.MergeCommit, given.MergedOnto, given.AlreadyMerged, given.Migration)
	return err
}

const selectMergeRequests = `
	SELECT r.id, r.decision_id, r.base_branch, r.repository, r.number, r.head_sha, r.base_sha, r.reason, r.policy_version, r.evidence_url, r.migration, r.state,
		coalesce(a.state, ''), coalesce(a.status, 0), coalesce(a.code, ''), coalesce(a.message, ''), coalesce(a.merge_commit_sha, ''), coalesce(a.merged_onto_sha, ''),
		coalesce(a.already_merged, false), coalesce(a.migration, false), coalesce(a.answered_at, r.last_sent_at)
	FROM merge_requests r LEFT JOIN LATERAL (SELECT * FROM merge_answers WHERE request_id = r.id ORDER BY id DESC LIMIT 1) a ON true `

func readMergeRequest(row pgx.CollectableRow) (MergeRequest, error) {
	var found MergeRequest
	request, given := &found.Request, &found.Answer
	err := row.Scan(&found.ID, &found.DecisionID, &found.BaseBranch, &request.Repository, &request.Number, &request.HeadSHA, &request.BaseSHA, &request.Reason, &request.PolicyVersion, &request.EvidenceURL, &request.Migration, &found.State,
		&given.State, &given.Status, &given.Code, &given.Message, &given.MergeCommit, &given.MergedOnto, &given.AlreadyMerged, &given.Migration, &found.AnsweredAt)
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

// LastMergeRequest returns the latest request for a pull request. It reports
// false if there is none.
func (s *Store) LastMergeRequest(ctx context.Context, subject facts.Subject) (MergeRequest, bool, error) {
	found, err := s.mergeRequests(ctx, `WHERE r.repository = $1 AND r.number = $2 ORDER BY r.id DESC LIMIT 1`, subject.Repository, subject.Number)
	if err != nil || len(found) == 0 {
		return MergeRequest{}, false, err
	}
	return found[0], true, nil
}

// OpenMergeRequests returns the requests of a repository that have no final answer.
func (s *Store) OpenMergeRequests(ctx context.Context, repository string) ([]MergeRequest, error) {
	return s.mergeRequests(ctx, `WHERE r.repository = $1 AND r.state = 'open' ORDER BY r.id`, repository)
}

// MergedBefore returns the number of an earlier pull request through which
// the same version and content already got into one of the same files, or 0.
func (s *Store) MergedBefore(ctx context.Context, subject facts.Subject, update facts.Update) (number int, err error) {
	wanted := identify(update)
	err = s.pool.QueryRow(ctx, `
		SELECT r.number FROM merge_requests r CROSS JOIN LATERAL jsonb_to_recordset(r.updates) AS u(datasource text, package text, version text, digest text, files jsonb)
		WHERE r.repository = $1 AND r.number <> $2 AND r.state IN ('merged', 'misplaced')
			AND u.datasource = $3 AND u.package = $4 AND u.version = $5 AND u.digest = $6 AND u.files ?| $7::text[]
		ORDER BY r.id DESC LIMIT 1`,
		subject.Repository, subject.Number, string(wanted.Datasource), wanted.Package, wanted.Version, wanted.Digest, wanted.Files).Scan(&number)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("look for an earlier merge: %w", err)
	}
	return number, nil
}
