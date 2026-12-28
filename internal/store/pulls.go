package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

// Comment is the comment peephole wrote on a pull request. ID is 0 when there is none.
type Comment struct {
	ID     int64
	Digest string
}

// SaveSnapshot stores the pull request, its head and the facts about it,
// voids reviews of any other head or base, and returns the comment recorded
// for it.
func (s *Store) SaveSnapshot(ctx context.Context, lease Lease, snapshot facts.Snapshot) (Comment, error) {
	encoded, err := encode(withLists(snapshot))
	if err != nil {
		return Comment{}, err
	}
	var comment Comment
	err = s.underLease(ctx, lease, func(transaction pgx.Tx) error {
		var id int64
		subject := snapshot.Subject
		err := transaction.QueryRow(ctx, `
			INSERT INTO pull_requests (repository, number, title, url, author_id, author_login) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (repository, number) DO UPDATE SET title = excluded.title, url = excluded.url,
				author_id = excluded.author_id, author_login = excluded.author_login, open = true, closed_at = NULL, last_seen_at = now()
			RETURNING id, coalesce(comment_id, 0), coalesce(comment_digest, '')`,
			subject.Repository, subject.Number, clean(snapshot.Title), clean(snapshot.URL), snapshot.Author.ID, clean(snapshot.Author.Login)).Scan(&id, &comment.ID, &comment.Digest)
		if err != nil {
			return err
		}
		if err := voidReviews(ctx, transaction, id, snapshot); err != nil {
			return err
		}
		_, err = transaction.Exec(ctx, `
			INSERT INTO heads (pull_request_id, head_sha, base_branch, snapshot, collected_at) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (pull_request_id, head_sha, base_branch) DO UPDATE SET snapshot = excluded.snapshot, collected_at = excluded.collected_at`,
			id, subject.HeadSHA, subject.BaseBranch, encoded, snapshot.CollectedAt)
		return err
	})
	if err != nil {
		return Comment{}, fmt.Errorf("save snapshot: %w", err)
	}
	return comment, nil
}

// SaveComment records which comment is peephole's own.
func (s *Store) SaveComment(ctx context.Context, lease Lease, subject facts.Subject, comment Comment) error {
	err := s.underLease(ctx, lease, func(transaction pgx.Tx) error {
		_, err := transaction.Exec(ctx, `UPDATE pull_requests SET comment_id = $3, comment_digest = $4 WHERE repository = $1 AND number = $2`,
			subject.Repository, subject.Number, comment.ID, comment.Digest)
		return err
	})
	if err != nil {
		return fmt.Errorf("save comment: %w", err)
	}
	return nil
}

// CloseMissing marks every pull request of the repository that is not in open as
// closed, and forgets what failed on it.
func (s *Store) CloseMissing(ctx context.Context, lease Lease, repository string, open []int) error {
	err := s.underLease(ctx, lease, func(transaction pgx.Tx) error {
		_, err := transaction.Exec(ctx, `UPDATE pull_requests SET open = false, closed_at = clock_timestamp() WHERE repository = $1 AND open AND NOT (number = ANY (coalesce($2::integer[], '{}')))`, repository, open)
		if err != nil {
			return err
		}
		_, err = transaction.Exec(ctx, `DELETE FROM failing_examinations WHERE repository = $1 AND NOT (number = ANY (coalesce($2::integer[], '{}')))`, repository, open)
		if err != nil {
			return err
		}
		return voidClosed(ctx, transaction, repository)
	})
	if err != nil {
		return fmt.Errorf("close pull requests: %w", err)
	}
	return nil
}

// Comment returns the stored comment of a pull request that was saved before.
func (s *Store) Comment(ctx context.Context, subject facts.Subject) (Comment, error) {
	var comment Comment
	err := s.pool.QueryRow(ctx, `SELECT coalesce(comment_id, 0), coalesce(comment_digest, '') FROM pull_requests WHERE repository = $1 AND number = $2`,
		subject.Repository, subject.Number).Scan(&comment.ID, &comment.Digest)
	if err != nil {
		return Comment{}, fmt.Errorf("read comment: %w", err)
	}
	return comment, nil
}

// LastFailed reports whether the latest decision on a pull request is the hold
// that follows a failure inside peephole.
func (s *Store) LastFailed(ctx context.Context, subject facts.Subject) (bool, error) {
	var failed bool
	err := s.pool.QueryRow(ctx, `
		SELECT coalesce((SELECT jsonb_path_exists(reasons, '$[*] ? (@.code == $code)', jsonb_build_object('code', $3::text))
			FROM decisions WHERE repository = $1 AND number = $2 ORDER BY id DESC LIMIT 1), false)`,
		subject.Repository, subject.Number, string(policy.InternalError)).Scan(&failed)
	if err != nil {
		return false, fmt.Errorf("read the latest decision: %w", err)
	}
	return failed, nil
}
