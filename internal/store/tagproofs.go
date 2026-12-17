package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// TagProof is a git tag that proved which version an image is. Object is what
// the tag pointed to when it was first used: a commit, or the tag object of an
// annotated or signed tag, which names one commit.
type TagProof struct {
	Repository  string
	Tag         string
	Object      string
	FirstUsedAt time.Time
}

// RememberTag records what a git tag points to. What was recorded at its
// first use stays.
func (s *Store) RememberTag(ctx context.Context, proof TagProof) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO git_tag_proofs (repository, tag, object) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		strings.ToLower(proof.Repository), proof.Tag, proof.Object)
	if err != nil {
		return fmt.Errorf("remember git tag: %w", err)
	}
	return nil
}

// RememberedTags returns the tags of a repository that were used as proof.
func (s *Store) RememberedTags(ctx context.Context, repository string) ([]TagProof, error) {
	rows, err := s.pool.Query(ctx, `SELECT repository, tag, object, first_used_at FROM git_tag_proofs WHERE repository = $1 ORDER BY tag`, strings.ToLower(repository))
	if err != nil {
		return nil, fmt.Errorf("read git tags: %w", err)
	}
	proofs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[TagProof])
	if err != nil {
		return nil, fmt.Errorf("read git tags: %w", err)
	}
	return proofs, nil
}
