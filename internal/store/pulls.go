package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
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
	encoded, err := encode(snapshot)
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
				author_id = excluded.author_id, author_login = excluded.author_login, open = true, last_seen_at = now()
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

// CloseMissing marks every pull request of the repository that is not in open as closed.
func (s *Store) CloseMissing(ctx context.Context, lease Lease, repository string, open []int) error {
	err := s.underLease(ctx, lease, func(transaction pgx.Tx) error {
		_, err := transaction.Exec(ctx, `UPDATE pull_requests SET open = false WHERE repository = $1 AND open AND NOT (number = ANY (coalesce($2::integer[], '{}')))`, repository, open)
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

// FirstSeen returns when this version with this content was first seen, and
// records it as seen now if it never was.
func (s *Store) FirstSeen(ctx context.Context, update facts.Update, content string) (time.Time, error) {
	var seen time.Time
	err := s.pool.QueryRow(ctx, `
		INSERT INTO soak_ledger (datasource, registry, package, version, content) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (datasource, registry, package, version, content) DO UPDATE SET first_seen_at = soak_ledger.first_seen_at
		RETURNING first_seen_at`, update.Datasource, clean(update.Registry), clean(update.Datasource.Canonical(update.Package)), clean(update.NewVersion), clean(content)).Scan(&seen)
	if err != nil {
		return time.Time{}, fmt.Errorf("read soak ledger: %w", err)
	}
	return seen, nil
}
