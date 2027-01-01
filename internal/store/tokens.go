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
	secretLength       = 26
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

// wellFormed spares the database a lookup for what cannot be a token.
func wellFormed(secret, prefix string) bool {
	random, found := strings.CutPrefix(secret, prefix)
	return found && len(random) == secretLength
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
	err := s.write(ctx, func(transaction pgx.Tx) error {
		return transaction.QueryRow(ctx, `INSERT INTO api_tokens (kind, name, digest) VALUES ('runner', $1, $2) RETURNING id, kind, created_at`, name, digest).Scan(&token.ID, &token.Kind, &token.CreatedAt)
	})
	var failure *pgconn.PgError
	if errors.As(err, &failure) && failure.Code == uniqueViolation {
		return Token{}, "", ErrTokenName
	}
	if err != nil {
		return Token{}, "", fmt.Errorf("create token: %w", err)
	}
	return token, secret, nil
}

// BuiltInRunner returns the number of the runner that peephole itself is, and
// adds it if there is none. Nobody knows a secret for it, and CreateRunnerToken
// refuses its name, which has a space. Revoking it works as for any other
// runner: its approvals stop counting, and it gets a new number.
func (s *Store) BuiltInRunner(ctx context.Context, name string) (int64, error) {
	const find = `SELECT id FROM api_tokens WHERE name = $1 AND revoked_at IS NULL`
	var id int64
	err := s.pool.QueryRow(ctx, find, name).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("find built-in runner: %w", err)
	}
	_, digest := newSecret(runnerTokenPrefix)
	err = s.write(ctx, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(ctx, `INSERT INTO api_tokens (kind, name, digest) VALUES ('runner', $1, $2) ON CONFLICT (name) WHERE revoked_at IS NULL DO NOTHING`, name, digest); err != nil {
			return err
		}
		return transaction.QueryRow(ctx, find, name).Scan(&id)
	})
	if err != nil {
		return 0, fmt.Errorf("find built-in runner: %w", err)
	}
	return id, nil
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

// RevokeToken ends a token at once. The reviews it holds become available
// again without counting its attempts, and its approvals stop counting. Its
// holds stay, because a hold is final for its commit.
func (s *Store) RevokeToken(ctx context.Context, id int64) error {
	err := s.write(ctx, func(transaction pgx.Tx) error {
		tag, err := transaction.Exec(ctx, `UPDATE api_tokens SET revoked_at = clock_timestamp() WHERE id = $1 AND revoked_at IS NULL`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrTokenUnknown
		}
		for _, statement := range []string{
			`UPDATE reviews r SET attempts = greatest(0, r.attempts - c.count)
			 FROM (SELECT review_id, count(*) FROM review_claims WHERE token_id = $1 AND used_at IS NULL GROUP BY review_id) c
			 WHERE r.id = c.review_id AND r.state = 'pending'`,
			`UPDATE review_claims SET voided_at = clock_timestamp() WHERE token_id = $1 AND used_at IS NULL AND voided_at IS NULL`,
		} {
			if _, err := transaction.Exec(ctx, statement, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	return nil
}

// Runner returns the number of the active runner token with this secret.
func (s *Store) Runner(ctx context.Context, secret string) (int64, error) {
	if !wellFormed(secret, runnerTokenPrefix) {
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
