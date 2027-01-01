package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	nextAttempt    = `CASE WHEN last_claimed_at <= clock_timestamp() - $2::interval THEN 1 ELSE attempts + 1 END`
	currentSubject = `r.head_sha = $3 AND r.base_branch = $4`

	// maxSubmissions limits how often one claim may try to deliver its verdict.
	maxSubmissions = 10
)

// ClaimLimits bound what runners can hold. VerdictLifetime is how long an
// approval of one part of a review counts.
type ClaimLimits struct {
	Lifetime    time.Duration
	MaxAttempts int
	PerRunner   int

	VerdictLifetime time.Duration
}

// LiveHead is what GitHub says about a pull request right now.
type LiveHead struct {
	HeadSHA    string
	BaseBranch string
	Open       bool
}

// voidReviews ends every review of the pull request that belongs to another
// head or base, or to an earlier push of the same commit, together with its
// claims and its verdict. It also ends one for which the git tags it can rest
// on were not recorded, because nobody could tell later whether they moved. A
// replica of an older version can open such a review during an upgrade.
func voidReviews(ctx context.Context, transaction pgx.Tx, pullRequest int64, snapshot facts.Snapshot) error {
	_, err := transaction.Exec(ctx, `
		WITH gone AS (
			UPDATE reviews SET state = 'void', offered = false, material = NULL
			WHERE pull_request_id = $1 AND state <> 'void' AND (head_sha <> $2 OR base_branch <> $3 OR pushed_at <> $4 OR NOT tags_remembered)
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

// ReviewState says where the review of a change stands. Missing means that it
// needs one and has none. Obstacles say why it cannot have one. ReviewID names
// the pending or finished review, Search what its reviewer was shown of the
// repository, and BaseSHA the base commit for which that was last confirmed.
type ReviewState struct {
	Missing   bool
	Obstacles []review.Obstacle
	ReviewID  int64
	Search    string
	BaseSHA   string
}

// Prepared is what a new review starts with. Sources identifies the list of
// release sources its material was collected with.
type Prepared struct {
	Material review.Material
	Sources  string
	Search   string
	BaseSHA  string
}

// SetOffered says whether runners may claim the pending review of a change.
// The caller's decision can be older than the latest verdict, so a change that
// has one needs no review. Obstacles are forgotten after some hours, because
// upstream may publish what was missing.
func (s *Store) SetOffered(ctx context.Context, lease Lease, subject facts.Subject, offered bool) (ReviewState, error) {
	var state ReviewState
	err := s.underLease(ctx, lease, func(transaction pgx.Tx) error {
		_, err := transaction.Exec(ctx, `
			UPDATE reviews r SET offered = $5 FROM pull_requests p
			WHERE p.id = r.pull_request_id AND p.repository = $1 AND p.number = $2 AND `+currentSubject+` AND r.state = 'pending'`,
			subject.Repository, subject.Number, subject.HeadSHA, subject.BaseBranch, offered)
		if err != nil {
			return err
		}
		verdict, err := findVerdict(ctx, transaction, subject)
		if err != nil {
			return err
		}
		var kind string
		var fresh bool
		err = transaction.QueryRow(ctx, `
			SELECT r.id, r.state, r.search, r.base_sha, r.obstacles, r.created_at > clock_timestamp() - $5::interval
			FROM reviews r JOIN pull_requests p ON p.id = r.pull_request_id
			WHERE p.repository = $1 AND p.number = $2 AND `+currentSubject+` AND r.state <> 'void'
			ORDER BY r.id DESC LIMIT 1`, subject.Repository, subject.Number, subject.HeadSHA, subject.BaseBranch, obstaclesLifetime).
			Scan(&state.ReviewID, &kind, &state.Search, &state.BaseSHA, &state.Obstacles, &fresh)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		usable := err == nil && (kind == "pending" || kind == "reviewed" && verdict != nil || kind == "impossible" && fresh)
		if !usable || !offered {
			state.Obstacles = nil
		}
		if !usable {
			state = ReviewState{Missing: offered && verdict == nil}
		}
		return nil
	})
	if err != nil {
		return ReviewState{}, fmt.Errorf("offer review: %w", err)
	}
	return state, nil
}

// ConfirmSearch records that the reviewer's view of the repository still
// holds for another base commit.
func (s *Store) ConfirmSearch(ctx context.Context, lease Lease, reviewID int64, baseSHA string) error {
	err := s.underLease(ctx, lease, func(transaction pgx.Tx) error {
		_, err := transaction.Exec(ctx, `UPDATE reviews SET base_sha = $2 WHERE id = $1 AND state <> 'void'`, reviewID, baseSHA)
		return err
	})
	if err != nil {
		return fmt.Errorf("confirm review: %w", err)
	}
	return nil
}

// VoidReview ends a review with its claims and its approval. A hold stays.
func (s *Store) VoidReview(ctx context.Context, lease Lease, reviewID int64) error {
	err := s.underLease(ctx, lease, func(transaction pgx.Tx) error { return voidReview(ctx, transaction, reviewID) })
	if err != nil {
		return fmt.Errorf("void review: %w", err)
	}
	return nil
}

// AddReview offers a change to runners, unless a verdict arrived in the
// meantime. The snapshot must have been saved and hold its pushes, and every
// git tag the material rests on must have been given to RememberTag.
func (s *Store) AddReview(ctx context.Context, lease Lease, snapshot facts.Snapshot, prepared Prepared) error {
	encoded, err := encode(prepared.Material)
	if err != nil {
		return err
	}
	return s.insertReview(ctx, lease, snapshot, "pending", encoded, []review.Obstacle{}, prepared)
}

// AddObstacles records that a change is not given to a reviewer, and why.
func (s *Store) AddObstacles(ctx context.Context, lease Lease, snapshot facts.Snapshot, obstacles []review.Obstacle, sources string) error {
	return s.insertReview(ctx, lease, snapshot, "impossible", nil, obstacles, Prepared{Sources: sources})
}

func (s *Store) insertReview(ctx context.Context, lease Lease, snapshot facts.Snapshot, state string, material []byte, obstacles []review.Obstacle, prepared Prepared) error {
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
			INSERT INTO reviews (pull_request_id, head_sha, base_branch, pushed_at, state, offered, material, obstacles, sources, search, base_sha, tags_remembered)
			SELECT id, $3, $4, $5, $6, $6 = 'pending', $7, $8, $9, $10, $11, true FROM pull_requests WHERE repository = $1 AND number = $2`,
			subject.Repository, subject.Number, subject.HeadSHA, subject.BaseBranch, lastPush(snapshot), state, material, encoded, prepared.Sources, prepared.Search, prepared.BaseSHA)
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
	_, err := s.writeOnce(ctx, `
		WITH gone AS (
			UPDATE reviews SET state = 'void', offered = false, material = NULL WHERE state <> 'void' AND sources <> $1 RETURNING id)
		UPDATE review_claims SET voided_at = clock_timestamp() WHERE voided_at IS NULL AND review_id IN (SELECT id FROM gone)`, sources)
	if err != nil {
		return fmt.Errorf("void reviews with other release sources: %w", err)
	}
	return nil
}

// Verdict implements review.Source. A hold is final for its commit: it is
// returned whatever happened to its review, its runner or the base branch,
// whichever pull request carries the commit and whatever other verdicts say. Otherwise it is the latest verdict for exactly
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
	var verdict review.Verdict
	var document []byte
	err = from.QueryRow(ctx, `
		SELECT v.review_id, v.report, v.expires_at, t.name, c.questions_version, c.findings, v.holds OR v.expires_at > clock_timestamp()
		FROM verdicts v JOIN reviews r ON r.id = v.review_id JOIN pull_requests p ON p.id = r.pull_request_id
			JOIN review_claims c ON c.id = v.claim_id JOIN api_tokens t ON t.id = c.token_id
		WHERE v.repository = $1 AND v.head_sha = $3 AND (v.holds OR p.number = $2 AND `+currentSubject+` AND r.state = 'reviewed' AND t.revoked_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM api_tokens earlier WHERE earlier.id = ANY (v.token_ids) AND earlier.revoked_at IS NOT NULL))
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
	given := report.VerdictOn(subject)
	given.ReviewID, given.ExpiresAt, given.Runner, given.Questions, given.Findings = verdict.ReviewID, verdict.ExpiresAt, verdict.Runner, verdict.Questions, verdict.Findings
	return &given, usable, nil
}

// Offers lists the reviews a runner can claim now, oldest first.
func (s *Store) Offers(ctx context.Context, limits ClaimLimits) ([]review.Offer, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT r.id, p.repository, p.number, r.head_sha, r.base_branch, r.created_at, r.attempts, coalesce(r.last_claimed_at, r.created_at)
		FROM reviews r JOIN pull_requests p ON p.id = r.pull_request_id
		WHERE r.state = 'pending' AND r.offered AND (r.attempts < $1 OR r.last_claimed_at <= clock_timestamp() - $2::interval)
			AND NOT EXISTS (SELECT 1 FROM review_claims c WHERE c.review_id = r.id AND `+activeClaim+`)
		ORDER BY r.id LIMIT $3`, limits.MaxAttempts, attemptsRenewAfter, maxListedReviews)
	if err != nil {
		return nil, fmt.Errorf("list reviews: %w", err)
	}
	offers, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (review.Offer, error) {
		var offer review.Offer
		err := row.Scan(&offer.ID, &offer.Subject.Repository, &offer.Subject.Number, &offer.Subject.HeadSHA, &offer.Subject.BaseBranch, &offer.CreatedAt, &offer.Attempts, &offer.LastAttempt)
		return offer, err
	})
	if err != nil {
		return nil, fmt.Errorf("list reviews: %w", err)
	}
	return offers, nil
}

// Claim hands a review to a runner and issues its verdict token. With release
// notes in several parts it is the first that has no verdict yet. Locks on the
// runner and the review make parallel claims wait for each other.
func (s *Store) Claim(ctx context.Context, runner, reviewID int64, limits ClaimLimits) (review.Assignment, error) {
	var assignment review.Assignment
	err := s.write(ctx, func(transaction pgx.Tx) error {
		if err := checkRunnerCanClaim(ctx, transaction, runner, limits); err != nil {
			return err
		}
		subject, err := takeReview(ctx, transaction, reviewID, limits)
		if err != nil {
			return err
		}
		next, err := nextPart(ctx, transaction, reviewID, limits.VerdictLifetime)
		if err != nil {
			return err
		}
		bundle := next.bundle
		findings, err := encode(append([]review.Finding{}, bundle.Material.Findings...))
		if err != nil {
			return err
		}
		secret, digest := newSecret(verdictTokenPrefix)
		assignment = review.Assignment{ReviewID: reviewID, Subject: subject, VerdictToken: secret, Bundle: bundle}
		return transaction.QueryRow(ctx, `
			INSERT INTO review_claims (review_id, token_id, digest, head_sha, base_branch, questions_version, asked, findings, incomplete_questions, part, parts, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, clock_timestamp() + $12::interval) RETURNING expires_at`,
			reviewID, runner, digest, subject.HeadSHA, subject.BaseBranch, bundle.QuestionsVersion, bundle.Asked(), findings, bundle.IncompleteQuestions(), next.key, next.keys, limits.Lifetime).Scan(&assignment.ExpiresAt)
	})
	if err != nil {
		return review.Assignment{}, fmt.Errorf("claim review: %w", err)
	}
	return assignment, nil
}

type reviewPart struct {
	bundle review.Bundle
	key    string
	keys   []string
}

func nextPart(ctx context.Context, from rowsQuerier, reviewID int64, lifetime time.Duration) (reviewPart, error) {
	snapshot, material, err := readMaterial(ctx, from, reviewID)
	if err != nil {
		return reviewPart{}, err
	}
	bundles, err := review.NewBundles(snapshot, material)
	if err != nil {
		return reviewPart{}, err
	}
	keys, err := partKeys(bundles)
	if err != nil {
		return reviewPart{}, err
	}
	approved, err := approvedParts(ctx, from, reviewID, lifetime)
	if err != nil {
		return reviewPart{}, err
	}
	next := max(0, slices.IndexFunc(keys, func(key string) bool { return !approved.has(key) }))
	return reviewPart{bundle: bundles[next], key: keys[next], keys: keys}, nil
}

// NextBundle returns what Claim would hand out for an offered review, without
// claiming it.
func (s *Store) NextBundle(ctx context.Context, reviewID int64, lifetime time.Duration) (review.Bundle, error) {
	next, err := nextPart(ctx, s.pool, reviewID, lifetime)
	if err != nil {
		return review.Bundle{}, fmt.Errorf("read review: %w", err)
	}
	return next.bundle, nil
}

// CountAttempt counts an attempt at an offered review that came to nothing
// before it was claimed.
func (s *Store) CountAttempt(ctx context.Context, reviewID int64) error {
	_, err := s.writeOnce(ctx, `UPDATE reviews SET last_claimed_at = clock_timestamp(), attempts = `+nextAttempt+` WHERE id = $1 AND state = 'pending'`, reviewID, attemptsRenewAfter)
	if err != nil {
		return fmt.Errorf("count attempt: %w", err)
	}
	return nil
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

func readMaterial(ctx context.Context, from querier, reviewID int64) (facts.Snapshot, review.Material, error) {
	var snapshot facts.Snapshot
	var material review.Material
	err := from.QueryRow(ctx, `
		SELECT h.snapshot, r.material FROM reviews r
		JOIN heads h ON h.pull_request_id = r.pull_request_id AND h.head_sha = r.head_sha AND h.base_branch = r.base_branch
		WHERE r.id = $1`, reviewID).Scan(&snapshot, &material)
	return snapshot, material, err
}

type heldClaim struct {
	id         int64
	reviewID   int64
	subject    facts.Subject
	asked      []review.Question
	incomplete []string
	part       string
	parts      []string
	void       bool
}

// OpenClaim is what a verdict token stands for. When it is void, the pull
// request moved or closed and only a hold can still be delivered.
type OpenClaim struct {
	Subject facts.Subject
	Asked   []review.Question
	Void    bool
}

// errVoid refuses anything but a hold for a review that has ended.
func errVoid() error {
	return review.Refuse(review.ReviewVoid, "the pull request moved or closed, so only a hold would still count")
}

type querier interface {
	QueryRow(ctx context.Context, sql string, arguments ...any) pgx.Row
}

type rowsQuerier interface {
	querier
	Query(ctx context.Context, sql string, arguments ...any) (pgx.Rows, error)
}

// CheckVerdictToken returns what a token may deliver a verdict for, or
// a Refusal. SubmitVerdict checks again.
func (s *Store) CheckVerdictToken(ctx context.Context, secret string, reviewID int64) (OpenClaim, error) {
	claim, err := findClaim(ctx, s.pool, secret, reviewID)
	if err != nil {
		return OpenClaim{}, fmt.Errorf("check verdict token: %w", err)
	}
	return OpenClaim{Subject: claim.subject, Asked: claim.asked, Void: claim.void}, nil
}

// CountSubmission counts one try to deliver the verdict of a claim. The claim
// ends when it has used up its tries, and the review is offered again.
func (s *Store) CountSubmission(ctx context.Context, secret string) error {
	var tries int
	err := s.write(ctx, func(transaction pgx.Tx) error {
		return transaction.QueryRow(ctx, `
			UPDATE review_claims SET submissions = submissions + 1, voided_at = CASE WHEN submissions >= $2 THEN clock_timestamp() ELSE voided_at END
			WHERE digest = $1 RETURNING submissions`, digestOf(secret), maxSubmissions).Scan(&tries)
	})
	if err != nil {
		return fmt.Errorf("count submission: %w", err)
	}
	if tries > maxSubmissions {
		return review.Refuse(review.TooManySubmissions, "the claim has used up its tries")
	}
	return nil
}

// ReturnSubmission takes back one CountSubmission.
func (s *Store) ReturnSubmission(ctx context.Context, secret string) error {
	if _, err := s.writeOnce(ctx, `UPDATE review_claims SET submissions = submissions - 1 WHERE digest = $1`, digestOf(secret)); err != nil {
		return fmt.Errorf("return submission: %w", err)
	}
	return nil
}

func findClaim(ctx context.Context, from querier, secret string, reviewID int64) (heldClaim, error) {
	if !wellFormed(secret, verdictTokenPrefix) {
		return heldClaim{}, errUnauthorized()
	}
	var claim heldClaim
	var revoked, used, expired bool
	err := from.QueryRow(ctx, `
		SELECT c.id, c.review_id, c.asked, c.incomplete_questions, c.part, c.parts, p.repository, p.number, c.head_sha, c.base_branch,
			t.revoked_at IS NOT NULL, c.used_at IS NOT NULL,
			c.voided_at IS NOT NULL OR r.state = 'void' OR NOT p.open OR r.head_sha <> c.head_sha OR r.base_branch <> c.base_branch,
			c.expires_at <= clock_timestamp()
		FROM review_claims c JOIN reviews r ON r.id = c.review_id JOIN pull_requests p ON p.id = r.pull_request_id JOIN api_tokens t ON t.id = c.token_id
		WHERE c.digest = $1`, digestOf(secret)).
		Scan(&claim.id, &claim.reviewID, &claim.asked, &claim.incomplete, &claim.part, &claim.parts, &claim.subject.Repository, &claim.subject.Number, &claim.subject.HeadSHA, &claim.subject.BaseBranch, &revoked, &used, &claim.void, &expired)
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
	case expired:
		return heldClaim{}, review.Refuse(review.TokenExpired, "the claim has expired")
	default:
		return claim, nil
	}
}

// SubmitVerdict records a verdict and uses up its token, or returns a Refusal
// and records none. Every condition is checked in one transaction that locks
// the runner, the review and the claim. live must have been read from GitHub
// just before; when it names another head or base, the review becomes void. A
// hold needs none of this: it is kept for its commit even when the review has
// ended, and counts as soon as that commit is the head again.
//
// An approval of one part of a review is kept until every part has
// one. Only then is there a verdict, which lasts from the first of them.
func (s *Store) SubmitVerdict(ctx context.Context, secret string, reviewID int64, report review.Report, live LiveHead, lifetime time.Duration) (Recorded, error) {
	var recorded Recorded
	var moved error
	err := s.write(ctx, func(transaction pgx.Tx) error {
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
		if report.Holds() {
			recorded.ExpiresAt, err = recordVerdict(ctx, transaction, claim, partApprovals{}, report, lifetime)
			return err
		}
		if claim.void {
			return errVoid()
		}
		if !live.Open || live.HeadSHA != claim.subject.HeadSHA || live.BaseBranch != claim.subject.BaseBranch {
			moved = review.Refuse(review.HeadMoved, "the pull request moved or closed, so the review is void")
			return voidReview(ctx, transaction, claim.reviewID)
		}
		if err := checkCanApprove(ctx, transaction, claim, report); err != nil {
			return err
		}
		recorded, err = approve(ctx, transaction, claim, report, lifetime)
		return err
	})
	if err = errors.Join(err, moved); err != nil {
		return Recorded{}, fmt.Errorf("submit verdict: %w", err)
	}
	return recorded, nil
}

func checkCanApprove(ctx context.Context, transaction pgx.Tx, claim heldClaim, report review.Report) error {
	var held bool
	err := transaction.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM verdicts WHERE repository = $1 AND head_sha = $2 AND holds)`, claim.subject.Repository, claim.subject.HeadSHA).Scan(&held)
	switch {
	case err != nil:
		return err
	case held:
		return review.Refuse(review.CommitHeld, "a reviewer already holds this commit, which is final")
	}
	if err := report.CheckMaterial(claim.incomplete); err != nil || report.Answers[review.Migrations].Reply != review.NotHere {
		return err
	}
	_, material, err := readMaterial(ctx, transaction, claim.reviewID)
	if err != nil {
		return err
	}
	return report.CheckPlaces(material.Mentions)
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

func voidReview(ctx context.Context, transaction pgx.Tx, reviewID int64) error {
	if _, err := transaction.Exec(ctx, `UPDATE reviews SET state = 'void', offered = false, material = NULL WHERE id = $1`, reviewID); err != nil {
		return err
	}
	_, err := transaction.Exec(ctx, `UPDATE review_claims SET voided_at = clock_timestamp() WHERE review_id = $1 AND voided_at IS NULL`, reviewID)
	return err
}

func recordVerdict(ctx context.Context, transaction pgx.Tx, claim heldClaim, earlier partApprovals, report review.Report, lifetime time.Duration) (expiresAt time.Time, err error) {
	encoded, err := encode(report)
	if err != nil {
		return time.Time{}, err
	}
	if _, err := transaction.Exec(ctx, `UPDATE review_claims SET used_at = clock_timestamp() WHERE id = $1`, claim.id); err != nil {
		return time.Time{}, err
	}
	if _, err := transaction.Exec(ctx, `UPDATE reviews SET state = 'reviewed', offered = false, material = NULL WHERE id = $1 AND state = 'pending'`, claim.reviewID); err != nil {
		return time.Time{}, err
	}
	err = transaction.QueryRow(ctx, `
		INSERT INTO verdicts (review_id, claim_id, repository, head_sha, holds, report, token_ids, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, coalesce($8, clock_timestamp()) + $9::interval) RETURNING expires_at`,
		claim.reviewID, claim.id, claim.subject.Repository, claim.subject.HeadSHA, report.Holds(), encoded, earlier.tokens(), earlier.first(), lifetime).Scan(&expiresAt)
	return expiresAt, err
}
