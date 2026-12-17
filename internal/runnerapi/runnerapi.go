// Package runnerapi is the HTTP interface through which runners list, claim
// and review changes. A runner token can do nothing else.
package runnerapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guard"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	// Prefix is the path below which every route lives.
	Prefix = "/runner/v1/"

	bearerScheme         = "Bearer "
	maxConcurrent        = 16
	maxTokenChecks       = 3
	requestTimeout       = time.Minute
	bodyTimeout          = 5 * time.Second
	returnTimeout        = 5 * time.Second
	writeTimeout         = time.Minute
	busyRetryAfter       = 5 * time.Second
	resultRecorded       = "recorded"
	internalErrorMessage = "internal error"
)

// Store is what the interface needs from the database.
type Store interface {
	Runner(ctx context.Context, secret string) (int64, error)
	Offers(ctx context.Context, limits store.ClaimLimits) ([]review.Offer, error)
	Claim(ctx context.Context, runner, reviewID int64, limits store.ClaimLimits) (review.Assignment, error)
	CheckVerdictToken(ctx context.Context, secret string, reviewID int64) (store.OpenClaim, error)
	CountSubmission(ctx context.Context, secret string) error
	ReturnSubmission(ctx context.Context, secret string) error
	SubmitVerdict(ctx context.Context, secret string, reviewID int64, report review.Report, live store.LiveHead, lifetime time.Duration) (store.Recorded, error)
}

// GitHub reads the current state of a pull request.
type GitHub interface {
	PullRequest(ctx context.Context, repository string, number int) (github.PullRequest, error)
}

// Options configure the handler.
type Options struct {
	Store           Store
	GitHub          GitHub
	Limits          store.ClaimLimits
	VerdictLifetime time.Duration
	Logger          *slog.Logger
	Metrics         *metrics.Registry
	Now             func() time.Time
}

type service struct {
	Options
	checks   chan struct{}
	slots    chan struct{}
	tokens   *tokenLimiter
	failures *windowLimiter
	verdicts *metrics.Metric
}

// New returns the handler for every path below Prefix. Nothing is read,
// counted against others or held for a request until its token is known to be
// valid, so that only tokens can use up what tokens need.
func New(options Options) http.Handler {
	s := &service{
		Options: options, checks: make(chan struct{}, maxTokenChecks), slots: make(chan struct{}, maxConcurrent),
		tokens: newTokenLimiter(options.Now), failures: newWindowLimiter(options.Now, maxFailures),
		verdicts: options.Metrics.NewCounter("peephole_verdicts_total", "Verdicts submitted by runners by result.", "result"),
	}
	routes := http.NewServeMux()
	routes.HandleFunc("GET "+Prefix+"reviews", s.handle(s.list))
	routes.HandleFunc("POST "+Prefix+"reviews/{id}/claim", s.handle(s.claim))
	routes.HandleFunc("POST "+Prefix+"reviews/{id}/verdict", s.handle(s.submit))
	return routes
}

type reply struct {
	status int
	body   any
}

// exchange is one request with the token it presented.
type exchange struct {
	*http.Request
	secret  string
	readFor func(time.Duration)
}

func (s *service) handle(serve func(exchange) (reply, error)) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		ctx, cancel := context.WithTimeout(request.Context(), requestTimeout)
		defer cancel()
		connection := http.NewResponseController(writer)
		_ = connection.SetWriteDeadline(time.Now().Add(requestTimeout + writeTimeout))
		current := exchange{Request: request.WithContext(ctx), readFor: func(limit time.Duration) { _ = connection.SetReadDeadline(time.Now().Add(limit)) }}
		if request.ContentLength != 0 {
			current.readFor(bodyTimeout)
			current.Body = http.MaxBytesReader(writer, request.Body, review.MaxReportBytes)
		}
		current.secret, _ = strings.CutPrefix(request.Header.Get("Authorization"), bearerScheme)
		var answer reply
		err := guard.Call(ctx, s.Logger, request.Method+" "+request.URL.Path, func() (err error) {
			answer, err = serve(current)
			return err
		})
		if err != nil {
			s.refuse(writer, current.Request, err)
			return
		}
		send(writer, answer.status, answer.body)
	}
}

// readBody gives the body its own time, whatever the request waited for
// before. A body that is late stays late, so that its connection is closed.
func (e exchange) readBody() ([]byte, error) {
	e.readFor(bodyTimeout)
	body, err := io.ReadAll(e.Body)
	if err != nil {
		return nil, err
	}
	e.readFor(requestTimeout)
	return body, nil
}

// take waits for a place until the request ends and returns how to give it back.
func take(ctx context.Context, places chan struct{}) (release func(), err error) {
	select {
	case places <- struct{}{}:
		return func() { <-places }, nil
	case <-ctx.Done():
		return nil, review.Refuse(review.Busy, "too many requests at once")
	}
}

// authenticated runs check, which looks up a token, and only then admits the
// token if it does not already have too much going on.
func (s *service) authenticated(ctx context.Context, secret string, limit tokenLimit, check func() error) (release func(), err error) {
	done, err := take(ctx, s.checks)
	if err != nil {
		return nil, err
	}
	err = func() error {
		defer done()
		return check()
	}()
	if err != nil {
		return nil, err
	}
	release, admitted := s.tokens.admit(secret, limit)
	if !admitted {
		return nil, review.Refuse(review.Busy, "this token has too many requests")
	}
	return release, nil
}

func (s *service) runner(request exchange) (runner int64, release func(), err error) {
	release, err = s.authenticated(request.Context(), request.secret, runnerLimit, func() error {
		runner, err = s.Store.Runner(request.Context(), request.secret)
		return err
	})
	return runner, release, err
}

func retryAfter(writer http.ResponseWriter, wait time.Duration) {
	writer.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
}

// OfferList is the answer to a request for pending reviews.
type OfferList struct {
	Reviews []review.Offer `json:"reviews"`
}

func (s *service) list(request exchange) (reply, error) {
	_, release, err := s.runner(request)
	if err != nil {
		return reply{}, err
	}
	defer release()
	done, err := take(request.Context(), s.slots)
	if err != nil {
		return reply{}, err
	}
	defer done()
	offers, err := s.Store.Offers(request.Context(), s.Limits)
	if err != nil {
		return reply{}, err
	}
	return reply{http.StatusOK, OfferList{Reviews: append([]review.Offer{}, offers...)}}, nil
}

func (s *service) claim(request exchange) (reply, error) {
	runner, release, err := s.runner(request)
	if err != nil {
		return reply{}, err
	}
	defer release()
	id, err := reviewID(request)
	if err != nil {
		return reply{}, err
	}
	done, err := take(request.Context(), s.slots)
	if err != nil {
		return reply{}, err
	}
	defer done()
	limits := s.Limits
	limits.VerdictLifetime = s.VerdictLifetime
	assignment, err := s.Store.Claim(request.Context(), runner, id, limits)
	if err != nil {
		return reply{}, err
	}
	assignment.ExpiresAt = assignment.ExpiresAt.UTC()
	s.Logger.InfoContext(request.Context(), "review claimed", "review", id, "runner", runner, "repository", assignment.Subject.Repository,
		"number", assignment.Subject.Number, "head", assignment.Subject.HeadSHA, "expires_at", assignment.ExpiresAt)
	return reply{http.StatusOK, assignment}, nil
}

func (s *service) submit(request exchange) (reply, error) {
	receipt, err := s.record(request)
	var refusal *review.Refusal
	switch {
	case err == nil:
		s.verdicts.Increment(resultRecorded)
	case errors.As(err, &refusal):
		s.verdicts.Increment(string(refusal.Code))
	}
	return reply{http.StatusCreated, receipt}, err
}

func (e exchange) readReport(claim store.OpenClaim) (review.Report, error) {
	body, err := e.readBody()
	if err != nil {
		return review.Report{}, unreadable(err)
	}
	return review.ParseReportOn(claim.Subject.HeadSHA, body, claim.Asked)
}

func (s *service) record(request exchange) (review.Receipt, error) {
	ctx := request.Context()
	id, err := reviewID(request)
	if err != nil {
		return review.Receipt{}, err
	}
	var claim store.OpenClaim
	release, err := s.authenticated(ctx, request.secret, verdictLimit, func() error {
		claim, err = s.Store.CheckVerdictToken(ctx, request.secret, id)
		return err
	})
	if err != nil {
		return review.Receipt{}, err
	}
	defer release()
	subject := claim.Subject
	report, unusable := request.readReport(claim)
	done, err := take(ctx, s.slots)
	if err != nil {
		return review.Receipt{}, err
	}
	defer done()
	var recorded store.Recorded
	err = s.counted(ctx, request.secret, func() error {
		if unusable != nil {
			return unusable
		}
		recorded, err = s.recordReport(ctx, request.secret, id, claim, report)
		return err
	})
	if err != nil {
		return review.Receipt{}, err
	}
	s.Logger.InfoContext(ctx, "verdict recorded", "review", id, "repository", subject.Repository, "number", subject.Number, "head", subject.HeadSHA,
		"recommendation", report.Recommendation, "risk", report.Risk, "unchecked", len(report.Unchecked), "parts_left", recorded.PartsLeft)
	return review.Receipt{ReviewID: id, Recommendation: report.Recommendation, Risk: report.Risk, Unchecked: report.Unchecked, ExpiresAt: recorded.ExpiresAt.UTC(), PartsLeft: recorded.PartsLeft}, nil
}

// counted runs work as one try of a claim. The try is given back if peephole
// could not answer, so that a verdict can be delivered again for as long as its
// claim lasts, but not if the caller has gone, who could otherwise ask for
// work without end.
func (s *service) counted(ctx context.Context, secret string, work func() error) (err error) {
	if err := s.Store.CountSubmission(ctx, secret); err != nil {
		return err
	}
	answered := false
	defer func() {
		if answered || errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		returning, cancel := context.WithTimeout(context.WithoutCancel(ctx), returnTimeout)
		defer cancel()
		if failure := s.Store.ReturnSubmission(returning, secret); failure != nil {
			s.Logger.WarnContext(ctx, "try not given back", "error", failure)
		}
	}()
	err = work()
	var refusal *review.Refusal
	answered = err == nil || errors.As(err, &refusal) && Final(refusal.Code)
	return err
}

func (s *service) recordReport(ctx context.Context, secret string, id int64, claim store.OpenClaim, report review.Report) (store.Recorded, error) {
	var head store.LiveHead
	if !report.Holds() && !claim.Void {
		live, err := s.GitHub.PullRequest(ctx, claim.Subject.Repository, claim.Subject.Number)
		if err != nil {
			s.Logger.WarnContext(ctx, "head not read before recording a verdict", "review", id, "error", err)
			return store.Recorded{}, review.Refuse(review.HeadUnknown, "GitHub did not say what the head is, try again")
		}
		head = store.LiveHead{HeadSHA: live.HeadSHA, BaseBranch: live.BaseBranch, Open: live.Open}
	}
	return s.Store.SubmitVerdict(ctx, secret, id, report, head, s.VerdictLifetime)
}

func unreadable(err error) error {
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		return review.Refuse(review.TooLarge, fmt.Sprintf("a verdict has at most %d bytes", large.Limit))
	}
	return review.Refuse(review.Malformed, "the request body could not be read")
}

func reviewID(request exchange) (int64, error) {
	id, err := strconv.ParseInt(request.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, review.Refuse(review.ReviewUnknown, "there is no such review")
	}
	return id, nil
}

var statuses = map[review.RefusalCode]int{
	review.Unauthorized:       http.StatusUnauthorized,
	review.TooManyFailures:    http.StatusTooManyRequests,
	review.Busy:               http.StatusServiceUnavailable,
	review.ReviewUnknown:      http.StatusNotFound,
	review.ReviewTaken:        http.StatusConflict,
	review.TooManyClaims:      http.StatusConflict,
	review.TooManySubmissions: http.StatusForbidden,
	review.CommitHeld:         http.StatusConflict,
	review.WrongReview:        http.StatusForbidden,
	review.TokenUsed:          http.StatusConflict,
	review.TokenExpired:       http.StatusForbidden,
	review.ReviewVoid:         http.StatusConflict,
	review.WrongCommit:        http.StatusConflict,
	review.HeadMoved:          http.StatusConflict,
	review.HeadUnknown:        http.StatusServiceUnavailable,
	review.TooLarge:           http.StatusRequestEntityTooLarge,
	review.Malformed:          http.StatusUnprocessableEntity,
	review.UnsupportedMerge:   http.StatusUnprocessableEntity,
	review.Outdated:           http.StatusServiceUnavailable,
}

// Final reports whether an answer with this code stays the same however often
// the request is repeated.
func Final(code review.RefusalCode) bool {
	status, known := statuses[code]
	return known && status < http.StatusInternalServerError
}

// Problem is the body of every answer that is not a success.
type Problem struct {
	Error *review.Refusal `json:"error"`
}

func (s *service) refuse(writer http.ResponseWriter, request *http.Request, err error) {
	var refusal *review.Refusal
	if !errors.As(err, &refusal) {
		s.Logger.ErrorContext(request.Context(), "runner request failed", "path", request.URL.Path, "error", err)
		send(writer, http.StatusInternalServerError, Problem{Error: review.Refuse(review.Internal, internalErrorMessage)})
		return
	}
	address := clientAddress(request)
	if refusal.Code == review.Unauthorized {
		if wait, over := s.failures.exceeded(address); over {
			retryAfter(writer, wait)
			refusal = review.Refuse(review.TooManyFailures, "too many requests with a wrong token")
		}
	}
	if statuses[refusal.Code] == http.StatusServiceUnavailable {
		retryAfter(writer, busyRetryAfter)
	}
	if refusal.Code != review.TooManyFailures {
		s.Logger.WarnContext(request.Context(), "runner request refused", "path", request.URL.Path, "address", address, "code", refusal.Code, "reason", refusal.Message)
	}
	send(writer, statuses[refusal.Code], Problem{Error: refusal})
}

func send(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}
