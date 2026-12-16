package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	runnerTokenPrefix  = "peephole_runner_"
	verdictTokenPrefix = "peephole_verdict_"
	uniqueViolation    = "23505"
)

var (
	// ErrTokenName means the name of a token cannot be used.
	ErrTokenName = errors.New("a token name has 1 to 64 letters, digits, dots, dashes or underscores and belongs to one active token")
	// ErrTokenUnknown means there is no active token with this number.
	ErrTokenUnknown = errors.New("no active token has this number")

	tokenName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// Token describes a runner token without its secret.
type Token struct {
	ID        int64
	Kind      string
	Name      string
	CreatedAt time.Time
	RevokedAt *time.Time
}

func newSecret(prefix string) (secret string, digest []byte) {
	secret = prefix + rand.Text()
	return secret, digestOf(secret)
}

func digestOf(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// CreateRunnerToken stores the digest of a new token and returns the secret,
// which cannot be read again.
func (s *Store) CreateRunnerToken(ctx context.Context, name string) (Token, string, error) {
	if !tokenName.MatchString(name) {
		return Token{}, "", ErrTokenName
	}
	secret, digest := newSecret(runnerTokenPrefix)
	token := Token{Name: name}
	err := s.pool.QueryRow(ctx, `INSERT INTO api_tokens (kind, name, digest) VALUES ('runner', $1, $2) RETURNING id, kind, created_at`, name, digest).Scan(&token.ID, &token.Kind, &token.CreatedAt)
	var failure *pgconn.PgError
	if errors.As(err, &failure) && failure.Code == uniqueViolation {
		return Token{}, "", ErrTokenName
	}
	if err != nil {
		return Token{}, "", fmt.Errorf("create token: %w", err)
	}
	return token, secret, nil
}

// Tokens lists every token, revoked ones included.
func (s *Store) Tokens(ctx context.Context) ([]Token, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, kind, name, created_at, revoked_at FROM api_tokens ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	tokens, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Token])
	if err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	return tokens, nil
}

// RevokeToken ends a token at once. The claims it holds and the verdicts it
// delivered stop counting.
func (s *Store) RevokeToken(ctx context.Context, id int64) error {
	tag, err := s.pool.Exec(ctx, `UPDATE api_tokens SET revoked_at = clock_timestamp() WHERE id = $1 AND revoked_at IS NULL`, id)
	if err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrTokenUnknown
	}
	return nil
}

// Runner returns the number of the active runner token with this secret.
func (s *Store) Runner(ctx context.Context, secret string) (int64, error) {
	if !strings.HasPrefix(secret, runnerTokenPrefix) {
		return 0, errUnauthorized()
	}
	var id int64
	err := s.pool.QueryRow(ctx, `SELECT id FROM api_tokens WHERE digest = $1 AND kind = 'runner' AND revoked_at IS NULL`, digestOf(secret)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, errUnauthorized()
	}
	if err != nil {
		return 0, fmt.Errorf("look up runner: %w", err)
	}
	return id, nil
}

func errUnauthorized() error {
	return review.Refuse(review.Unauthorized, "the token is unknown or revoked")
}
