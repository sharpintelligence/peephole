package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	attemptsRenewAfter = 24 * time.Hour
	obstaclesLifetime  = 6 * time.Hour
	maxListedReviews   = 100

	activeClaim    = `c.used_at IS NULL AND c.voided_at IS NULL AND c.expires_at > clock_timestamp()`
	currentSubject = `r.head_sha = $3 AND r.base_branch = $4`

	// maxSubmissions limits how often one claim may try to deliver its verdict.
	maxSubmissions = 10
)

// ClaimLimits bound what runners can hold.
type ClaimLimits struct {
	Lifetime    time.Duration
	MaxAttempts int
	PerRunner   int
}

// LiveHead is what GitHub says about a pull request right now.
type LiveHead struct {
	HeadSHA    string
	BaseBranch string
	Open       bool
}

// voidReviews ends every review of the pull request that belongs to another
// head or base, or to an earlier push of the same commit, together with its
// claims and its verdict.
func voidReviews(ctx context.Context, transaction pgx.Tx, pullRequest int64, snapshot facts.Snapshot) error {
	_, err := transaction.Exec(ctx, `
		WITH gone AS (
			UPDATE reviews SET state = 'void', offered = false, material = NULL
			WHERE pull_request_id = $1 AND state <> 'void' AND (head_sha <> $2 OR base_branch <> $3 OR pushed_at <> $4)
			RETURNING id)
		UPDATE review_claims SET voided_at = clock_timestamp() WHERE voided_at IS NULL AND review_id IN (SELECT id FROM gone)`,
		pullRequest, snapshot.Subject.HeadSHA, snapshot.Subject.BaseBranch, lastPush(snapshot))
	return err
}

func voidClosed(ctx context.Context, transaction pgx.Tx, repository string) error {
	_, err := transaction.Exec(ctx, `
		WITH gone AS (
			UPDATE reviews r SET state = 'void', offered = false, material = NULL FROM pull_requests p
			WHERE p.id = r.pull_request_id AND p.repository = $1 AND NOT p.open AND r.state <> 'void'
			RETURNING r.id)
		UPDATE review_claims SET voided_at = clock_timestamp() WHERE voided_at IS NULL AND review_id IN (SELECT id FROM gone)`, repository)
	return err
}

func lastPush(snapshot facts.Snapshot) *time.Time {
	if len(snapshot.Pushes) == 0 {
		return nil
	}
	return &snapshot.Pushes[0].At
}

// ReviewState says what a change still needs before a runner can review it.
// Missing means that it has no review yet. Obstacles say why it cannot have one.
type ReviewState struct {
	Missing   bool
	Obstacles []review.Obstacle
}

// SetOffered says whether runners may claim the pending review of a change.
// The caller's decision can be older than the latest verdict, so a change that
// has one needs no review. Obstacles are forgotten after some hours, because
// upstream may publish what was missing.
func (s *Store) SetOffered(ctx context.Context, lease Lease, subject facts.Subject, offered bool) (ReviewState, error) {
	var state ReviewState
	err := s.underLease(ctx, lease, func(transaction pgx.Tx) error {
		tag, err := transaction.Exec(ctx, `
			UPDATE reviews r SET offered = $5 FROM pull_requests p
			WHERE p.id = r.pull_request_id AND p.repository = $1 AND p.number = $2 AND `+currentSubject+` AND r.state = 'pending'`,
			subject.Repository, subject.Number, subject.HeadSHA, subject.BaseBranch, offered)
		if err != nil || !offered || tag.RowsAffected() > 0 {
			return err
		}
		verdict, err := findVerdict(ctx, transaction, subject)
		if verdict != nil || err != nil {
			return err
		}
		err = transaction.QueryRow(ctx, `
			SELECT r.obstacles FROM reviews r JOIN pull_requests p ON p.id = r.pull_request_id
			WHERE p.repository = $1 AND p.number = $2 AND `+currentSubject+` AND r.state = 'impossible' AND r.created_at > clock_timestamp() - $5::interval
			ORDER BY r.id DESC LIMIT 1`, subject.Repository, subject.Number, subject.HeadSHA, subject.BaseBranch, obstaclesLifetime).Scan(&state.Obstacles)
		if errors.Is(err, pgx.ErrNoRows) {
			state.Missing = true
			return nil
		}
		return err
	})
	if err != nil {
		return ReviewState{}, fmt.Errorf("offer review: %w", err)
	}
	return state, nil
}

// AddReview offers a change to runners, unless a verdict arrived in the
// meantime. The snapshot must have been saved and hold its pushes. sources
// identifies the list of release sources the material was collected with.
func (s *Store) AddReview(ctx context.Context, lease Lease, snapshot facts.Snapshot, material review.Material, sources string) error {
	encoded, err := encode(material)
	if err != nil {
		return err
	}
	return s.insertReview(ctx, lease, snapshot, "pending", encoded, []review.Obstacle{}, sources)
}

// AddObstacles records that a change is not given to a reviewer, and why.
func (s *Store) AddObstacles(ctx context.Context, lease Lease, snapshot facts.Snapshot, obstacles []review.Obstacle, sources string) error {
	return s.insertReview(ctx, lease, snapshot, "impossible", nil, obstacles, sources)
}

func (s *Store) insertReview(ctx context.Context, lease Lease, snapshot facts.Snapshot, state string, material []byte, obstacles []review.Obstacle, sources string) error {
	encoded, err := encode(obstacles)
	if err != nil {
		return err
	}
	subject := snapshot.Subject
	err = s.underLease(ctx, lease, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(ctx, `SELECT 1 FROM pull_requests WHERE repository = $1 AND number = $2 FOR UPDATE`, subject.Repository, subject.Number); err != nil {
			return err
		}
		if verdict, err := findVerdict(ctx, transaction, subject); verdict != nil || err != nil {
			return err
		}
		_, err := transaction.Exec(ctx, `
			INSERT INTO reviews (pull_request_id, head_sha, base_branch, pushed_at, state, offered, material, obstacles, sources)
			SELECT id, $3, $4, $5, $6, $6 = 'pending', $7, $8, $9 FROM pull_requests WHERE repository = $1 AND number = $2`,
			subject.Repository, subject.Number, subject.HeadSHA, subject.BaseBranch, lastPush(snapshot), state, material, encoded, sources)
		return err
	})
	if err != nil {
		return fmt.Errorf("add review: %w", err)
	}
	return nil
}

// VoidOtherSources ends every review whose material was collected with
// another list of release sources, with its claims and its approval. Holds stay.
func (s *Store) VoidOtherSources(ctx context.Context, sources string) error {
	_, err := s.pool.Exec(ctx, `
		WITH gone AS (
			UPDATE reviews SET state = 'void', offered = false, material = NULL WHERE state <> 'void' AND sources <> $1 RETURNING id)
		UPDATE review_claims SET voided_at = clock_timestamp() WHERE voided_at IS NULL AND review_id IN (SELECT id FROM gone)`, sources)
	if err != nil {
		return fmt.Errorf("void reviews with other release sources: %w", err)
	}
	return nil
}

// Verdict implements review.Source. A hold is final for its commit: it is
// returned whatever happened to its review, its runner or the base branch, and
// whatever other verdicts say. Otherwise it is the latest verdict for exactly
// this change, unless its review is void or its runner's token was revoked.
func (s *Store) Verdict(ctx context.Context, subject facts.Subject) (*review.Verdict, error) {
	verdict, _, err := readVerdict(ctx, s.pool, subject)
	return verdict, err
}

// findVerdict returns the verdict that makes another review unnecessary.
func findVerdict(ctx context.Context, from querier, subject facts.Subject) (*review.Verdict, error) {
	verdict, usable, err := readVerdict(ctx, from, subject)
	if !usable {
		return nil, err
	}
	return verdict, err
}

func readVerdict(ctx context.Context, from querier, subject facts.Subject) (found *review.Verdict, usable bool, err error) {
	verdict := review.Verdict{Subject: subject}
	var document []byte
	err = from.QueryRow(ctx, `
		SELECT v.review_id, v.report, v.expires_at, t.name, c.questions_version, c.findings, v.holds OR v.expires_at > clock_timestamp()
		FROM verdicts v JOIN reviews r ON r.id = v.review_id JOIN pull_requests p ON p.id = v.pull_request_id
			JOIN review_claims c ON c.id = v.claim_id JOIN api_tokens t ON t.id = c.token_id
		WHERE p.repository = $1 AND p.number = $2 AND v.head_sha = $3 AND (v.holds OR `+currentSubject+` AND r.state = 'reviewed' AND t.revoked_at IS NULL)
		ORDER BY v.holds DESC, v.id DESC LIMIT 1`, subject.Repository, subject.Number, subject.HeadSHA, subject.BaseBranch).
		Scan(&verdict.ReviewID, &document, &verdict.ExpiresAt, &verdict.Runner, &verdict.Questions, &verdict.Findings, &usable)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read verdict: %w", err)
	}
	var report review.Report
	if err := json.Unmarshal(document, &report); err != nil {
		return nil, false, fmt.Errorf("read verdict: %w", err)
	}
	verdict.Report = &report
	verdict.Recommendation, verdict.Risk, verdict.Summary, verdict.Model = report.Recommendation, report.Risk, report.Summary, report.Model
	return &verdict, usable, nil
}

// Offers lists the reviews a runner can claim now, oldest first.
func (s *Store) Offers(ctx context.Context, limits ClaimLimits) ([]review.Offer, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT r.id, p.repository, p.number, r.head_sha, r.base_branch, r.created_at, r.attempts
		FROM reviews r JOIN pull_requests p ON p.id = r.pull_request_id
		WHERE r.state = 'pending' AND r.offered AND (r.attempts < $1 OR r.last_claimed_at <= clock_timestamp() - $2::interval)
			AND NOT EXISTS (SELECT 1 FROM review_claims c WHERE c.review_id = r.id AND `+activeClaim+`)
		ORDER BY r.id LIMIT $3`, limits.MaxAttempts, attemptsRenewAfter, maxListedReviews)
	if err != nil {
		return nil, fmt.Errorf("list reviews: %w", err)
	}
	offers, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (review.Offer, error) {
		var offer review.Offer
		err := row.Scan(&offer.ID, &offer.Subject.Repository, &offer.Subject.Number, &offer.Subject.HeadSHA, &offer.Subject.BaseBranch, &offer.CreatedAt, &offer.Attempts)
		return offer, err
	})
	if err != nil {
		return nil, fmt.Errorf("list reviews: %w", err)
	}
	return offers, nil
}

// Claim hands a review to a runner and issues its verdict token. Locks on the
// runner and the review make parallel claims wait for each other.
func (s *Store) Claim(ctx context.Context, runner, reviewID int64, limits ClaimLimits) (review.Assignment, error) {
	var assignment review.Assignment
	err := pgx.BeginFunc(ctx, s.pool, func(transaction pgx.Tx) error {
		if err := checkRunnerCanClaim(ctx, transaction, runner, limits); err != nil {
			return err
		}
		subject, err := takeReview(ctx, transaction, reviewID, limits)
		if err != nil {
			return err
		}
		snapshot, material, err := readMaterial(ctx, transaction, reviewID)
		if err != nil {
			return err
		}
		bundle, err := review.NewBundle(snapshot, material)
		if err != nil {
			return err
		}
		findings, err := encode(append([]review.Finding{}, material.Findings...))
		if err != nil {
			return err
		}
		secret, digest := newSecret(verdictTokenPrefix)
		assignment = review.Assignment{ReviewID: reviewID, Subject: subject, VerdictToken: secret, Bundle: bundle}
		return transaction.QueryRow(ctx, `
			INSERT INTO review_claims (review_id, token_id, digest, head_sha, base_branch, questions_version, asked, findings, incomplete_questions, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, clock_timestamp() + $10::interval) RETURNING expires_at`,
			reviewID, runner, digest, subject.HeadSHA, subject.BaseBranch, bundle.QuestionsVersion, bundle.Asked(), findings, bundle.IncompleteQuestions(), limits.Lifetime).Scan(&assignment.ExpiresAt)
	})
	if err != nil {
		return review.Assignment{}, fmt.Errorf("claim review: %w", err)
	}
	return assignment, nil
}

func checkRunnerCanClaim(ctx context.Context, transaction pgx.Tx, runner int64, limits ClaimLimits) error {
	var revoked bool
	if err := transaction.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM api_tokens WHERE id = $1 FOR UPDATE`, runner).Scan(&revoked); err != nil {
		return err
	}
	if revoked {
		return errUnauthorized()
	}
	var held int
	if err := transaction.QueryRow(ctx, `SELECT count(*) FROM review_claims c WHERE c.token_id = $1 AND `+activeClaim, runner).Scan(&held); err != nil {
		return err
	}
	if held >= limits.PerRunner {
		return review.Refuse(review.TooManyClaims, fmt.Sprintf("this runner already holds %d reviews", held))
	}
	return nil
}

func takeReview(ctx context.Context, transaction pgx.Tx, reviewID int64, limits ClaimLimits) (facts.Subject, error) {
	var known bool
	err := transaction.QueryRow(ctx, `SELECT true FROM reviews WHERE id = $1 FOR UPDATE`, reviewID).Scan(&known)
	if errors.Is(err, pgx.ErrNoRows) {
		return facts.Subject{}, review.Refuse(review.ReviewUnknown, "there is no such review")
	}
	if err != nil {
		return facts.Subject{}, err
	}
	var subject facts.Subject
	err = transaction.QueryRow(ctx, `
		UPDATE reviews r SET last_claimed_at = clock_timestamp(),
			attempts = CASE WHEN r.last_claimed_at <= clock_timestamp() - $3::interval THEN 1 ELSE r.attempts + 1 END
		FROM pull_requests p
		WHERE r.id = $1 AND p.id = r.pull_request_id AND r.state = 'pending' AND r.offered
			AND (r.attempts < $2 OR r.last_claimed_at <= clock_timestamp() - $3::interval)
			AND NOT EXISTS (SELECT 1 FROM review_claims c WHERE c.review_id = r.id AND `+activeClaim+`)
		RETURNING p.repository, p.number, r.head_sha, r.base_branch`, reviewID, limits.MaxAttempts, attemptsRenewAfter).
		Scan(&subject.Repository, &subject.Number, &subject.HeadSHA, &subject.BaseBranch)
	if errors.Is(err, pgx.ErrNoRows) {
		return facts.Subject{}, review.Refuse(review.ReviewTaken, "the review is finished, withdrawn, out of attempts or held by a runner")
	}
	return subject, err
}

func readMaterial(ctx context.Context, transaction pgx.Tx, reviewID int64) (facts.Snapshot, review.Material, error) {
	var snapshot facts.Snapshot
	var material review.Material
	err := transaction.QueryRow(ctx, `
		SELECT h.snapshot, r.material FROM reviews r
		JOIN heads h ON h.pull_request_id = r.pull_request_id AND h.head_sha = r.head_sha AND h.base_branch = r.base_branch
		WHERE r.id = $1`, reviewID).Scan(&snapshot, &material)
	return snapshot, material, err
}

type heldClaim struct {
	id          int64
	reviewID    int64
	pullRequest int64
	subject     facts.Subject
	asked       []review.Question
	incomplete  []string
}

// OpenClaim is what a verdict token stands for.
type OpenClaim struct {
	Subject facts.Subject
	Asked   []review.Question
}

type querier interface {
	QueryRow(ctx context.Context, sql string, arguments ...any) pgx.Row
}

// CheckVerdictToken returns what a token may deliver a verdict for, or
// a Refusal. SubmitVerdict checks again.
func (s *Store) CheckVerdictToken(ctx context.Context, secret string, reviewID int64) (OpenClaim, error) {
	claim, err := findClaim(ctx, s.pool, secret, reviewID)
	if err != nil {
		return OpenClaim{}, fmt.Errorf("check verdict token: %w", err)
	}
	return OpenClaim{Subject: claim.subject, Asked: claim.asked}, nil
}

// CountSubmission counts one try to deliver the verdict of a claim. The claim
// ends when it has used up its tries, and the review is offered again.
func (s *Store) CountSubmission(ctx context.Context, secret string) error {
	var tries int
	err := s.pool.QueryRow(ctx, `
		UPDATE review_claims SET submissions = submissions + 1, voided_at = CASE WHEN submissions >= $2 THEN clock_timestamp() ELSE voided_at END
		WHERE digest = $1 RETURNING submissions`, digestOf(secret), maxSubmissions).Scan(&tries)
	if err != nil {
		return fmt.Errorf("count submission: %w", err)
	}
	if tries > maxSubmissions {
		return review.Refuse(review.TooManySubmissions, "the claim has used up its tries")
	}
	return nil
}

func findClaim(ctx context.Context, from querier, secret string, reviewID int64) (heldClaim, error) {
	if !wellFormed(secret, verdictTokenPrefix) {
		return heldClaim{}, errUnauthorized()
	}
	var claim heldClaim
	var revoked, used, void, expired bool
	err := from.QueryRow(ctx, `
		SELECT c.id, c.review_id, p.id, c.asked, c.incomplete_questions, p.repository, p.number, c.head_sha, c.base_branch,
			t.revoked_at IS NOT NULL, c.used_at IS NOT NULL,
			c.voided_at IS NOT NULL OR r.state = 'void' OR NOT p.open OR r.head_sha <> c.head_sha OR r.base_branch <> c.base_branch,
			c.expires_at <= clock_timestamp()
		FROM review_claims c JOIN reviews r ON r.id = c.review_id JOIN pull_requests p ON p.id = r.pull_request_id JOIN api_tokens t ON t.id = c.token_id
		WHERE c.digest = $1`, digestOf(secret)).
		Scan(&claim.id, &claim.reviewID, &claim.pullRequest, &claim.asked, &claim.incomplete, &claim.subject.Repository, &claim.subject.Number, &claim.subject.HeadSHA, &claim.subject.BaseBranch, &revoked, &used, &void, &expired)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return heldClaim{}, err
	}
	switch {
	case err != nil, revoked:
		return heldClaim{}, errUnauthorized()
	case claim.reviewID != reviewID:
		return heldClaim{}, review.Refuse(review.WrongReview, "the token belongs to another review")
	case used:
		return heldClaim{}, review.Refuse(review.TokenUsed, "the token has already delivered its verdict")
	case void:
		return heldClaim{}, review.Refuse(review.ReviewVoid, "the pull request moved or closed, or the claim ran out of tries")
	case expired:
		return heldClaim{}, review.Refuse(review.TokenExpired, "the claim has expired")
	default:
		return claim, nil
	}
}

// SubmitVerdict records a verdict and uses up its token, or returns a Refusal
// and records none. Every condition is checked in one transaction that locks
// the runner, the review and the claim. live must have been read from GitHub
// just before; when it names another head or base, the review becomes void.
func (s *Store) SubmitVerdict(ctx context.Context, secret string, reviewID int64, report review.Report, live LiveHead, lifetime time.Duration) (time.Time, error) {
	encoded, err := encode(report)
	if err != nil {
		return time.Time{}, err
	}
	var expiresAt time.Time
	var moved error
	err = pgx.BeginFunc(ctx, s.pool, func(transaction pgx.Tx) error {
		if err := lockClaim(ctx, transaction, secret); err != nil {
			return err
		}
		claim, err := findClaim(ctx, transaction, secret, reviewID)
		if err != nil {
			return err
		}
		if report.HeadSHA != claim.subject.HeadSHA {
			return review.Refuse(review.WrongCommit, "the verdict is for "+report.HeadSHA+", the review for "+claim.subject.HeadSHA)
		}
		if !live.Open || live.HeadSHA != claim.subject.HeadSHA || live.BaseBranch != claim.subject.BaseBranch {
			moved = review.Refuse(review.HeadMoved, "the pull request moved or closed, so the review is void")
			return voidReview(ctx, transaction, claim)
		}
		if !report.Holds() {
			if err := checkCanApprove(ctx, transaction, claim); err != nil {
				return err
			}
		}
		return recordVerdict(ctx, transaction, claim, report.Holds(), encoded, lifetime, &expiresAt)
	})
	if err = errors.Join(err, moved); err != nil {
		return time.Time{}, fmt.Errorf("submit verdict: %w", err)
	}
	return expiresAt, nil
}

func checkCanApprove(ctx context.Context, transaction pgx.Tx, claim heldClaim) error {
	var held bool
	err := transaction.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM verdicts WHERE pull_request_id = $1 AND head_sha = $2 AND holds)`, claim.pullRequest, claim.subject.HeadSHA).Scan(&held)
	switch {
	case err != nil:
		return err
	case held:
		return review.Refuse(review.CommitHeld, "a reviewer already holds this commit, which is final")
	case len(claim.incomplete) > 0:
		return review.Refuse(review.UnsupportedMerge, "the material was incomplete for "+strings.Join(claim.incomplete, ", "))
	default:
		return nil
	}
}

// lockClaim takes locks in the order every writer uses: runner, pull request,
// review, claim.
func lockClaim(ctx context.Context, transaction pgx.Tx, secret string) error {
	for _, statement := range []string{
		`SELECT 1 FROM api_tokens WHERE id = (SELECT token_id FROM review_claims WHERE digest = $1) FOR SHARE`,
		`SELECT 1 FROM pull_requests WHERE id = (SELECT r.pull_request_id FROM review_claims c JOIN reviews r ON r.id = c.review_id WHERE c.digest = $1) FOR UPDATE`,
		`SELECT 1 FROM reviews WHERE id = (SELECT review_id FROM review_claims WHERE digest = $1) FOR UPDATE`,
		`SELECT 1 FROM review_claims WHERE digest = $1 FOR UPDATE`,
	} {
		if _, err := transaction.Exec(ctx, statement, digestOf(secret)); err != nil {
			return err
		}
	}
	return nil
}

func voidReview(ctx context.Context, transaction pgx.Tx, claim heldClaim) error {
	if _, err := transaction.Exec(ctx, `UPDATE reviews SET state = 'void', offered = false, material = NULL WHERE id = $1`, claim.reviewID); err != nil {
		return err
	}
	_, err := transaction.Exec(ctx, `UPDATE review_claims SET voided_at = clock_timestamp() WHERE review_id = $1 AND voided_at IS NULL`, claim.reviewID)
	return err
}

func recordVerdict(ctx context.Context, transaction pgx.Tx, claim heldClaim, holds bool, report []byte, lifetime time.Duration, expiresAt *time.Time) error {
	if _, err := transaction.Exec(ctx, `UPDATE review_claims SET used_at = clock_timestamp() WHERE id = $1`, claim.id); err != nil {
		return err
	}
	if _, err := transaction.Exec(ctx, `UPDATE reviews SET state = 'reviewed', offered = false, material = NULL WHERE id = $1`, claim.reviewID); err != nil {
		return err
	}
	return transaction.QueryRow(ctx, `
		INSERT INTO verdicts (review_id, claim_id, pull_request_id, head_sha, holds, report, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, clock_timestamp() + $7::interval) RETURNING expires_at`,
		claim.reviewID, claim.id, claim.pullRequest, claim.subject.HeadSHA, holds, report, lifetime).Scan(expiresAt)
}
