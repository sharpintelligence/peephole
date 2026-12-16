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

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	// Prefix is the path below which every route lives.
	Prefix = "/runner/v1/"

	bearerScheme         = "Bearer "
	maxConcurrent        = 16
	requestTimeout       = time.Minute
	busyRetryAfter       = 5 * time.Second
	resultRecorded       = "recorded"
	internalErrorMessage = "internal error"
)

// Store is what the interface needs from the database.
type Store interface {
	Runner(ctx context.Context, secret string) (int64, error)
	Offers(ctx context.Context, limits store.ClaimLimits) ([]review.Offer, error)
	Claim(ctx context.Context, runner, reviewID int64, limits store.ClaimLimits) (review.Assignment, error)
	CheckVerdictToken(ctx context.Context, secret string, reviewID int64) (facts.Subject, error)
	SubmitVerdict(ctx context.Context, secret string, reviewID int64, report review.Report, live store.LiveHead, lifetime time.Duration) (time.Time, error)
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
	slots    chan struct{}
	failures *failureLimiter
	verdicts *metrics.Metric
}

// New returns the handler for every path below Prefix.
func New(options Options) http.Handler {
	s := &service{
		Options: options, slots: make(chan struct{}, maxConcurrent), failures: newFailureLimiter(options.Now),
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

func (s *service) handle(serve func(*http.Request, string) (reply, error)) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		address := clientAddress(request)
		ctx, cancel := context.WithTimeout(request.Context(), requestTimeout)
		defer cancel()
		request = request.WithContext(ctx)
		answer, err := s.admit(writer, request, address, serve)
		if err != nil {
			s.refuse(writer, request, address, err)
			return
		}
		send(writer, answer.status, answer.body)
	}
}

func (s *service) admit(writer http.ResponseWriter, request *http.Request, address string, serve func(*http.Request, string) (reply, error)) (reply, error) {
	if wait := s.failures.blockedFor(address); wait > 0 {
		retryAfter(writer, wait)
		return reply{}, review.Refuse(review.TooManyFailures, "too many requests with a wrong token")
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		retryAfter(writer, busyRetryAfter)
		return reply{}, review.Refuse(review.Busy, "too many requests at once")
	}
	secret, found := strings.CutPrefix(request.Header.Get("Authorization"), bearerScheme)
	if !found || secret == "" {
		return reply{}, review.Refuse(review.Unauthorized, "a bearer token is required")
	}
	_ = http.NewResponseController(writer).SetReadDeadline(time.Now().Add(requestTimeout))
	request.Body = http.MaxBytesReader(writer, request.Body, review.MaxReportBytes)
	return serve(request, secret)
}

func retryAfter(writer http.ResponseWriter, wait time.Duration) {
	writer.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
}

// OfferList is the answer to a request for pending reviews.
type OfferList struct {
	Reviews []review.Offer `json:"reviews"`
}

func (s *service) list(request *http.Request, secret string) (reply, error) {
	if _, err := s.Store.Runner(request.Context(), secret); err != nil {
		return reply{}, err
	}
	offers, err := s.Store.Offers(request.Context(), s.Limits)
	if err != nil {
		return reply{}, err
	}
	return reply{http.StatusOK, OfferList{Reviews: append([]review.Offer{}, offers...)}}, nil
}

func (s *service) claim(request *http.Request, secret string) (reply, error) {
	runner, err := s.Store.Runner(request.Context(), secret)
	if err != nil {
		return reply{}, err
	}
	id, err := reviewID(request)
	if err != nil {
		return reply{}, err
	}
	assignment, err := s.Store.Claim(request.Context(), runner, id, s.Limits)
	if err != nil {
		return reply{}, err
	}
	s.Logger.InfoContext(request.Context(), "review claimed", "review", id, "runner", runner, "repository", assignment.Subject.Repository,
		"number", assignment.Subject.Number, "head", assignment.Subject.HeadSHA, "expires_at", assignment.ExpiresAt)
	return reply{http.StatusOK, assignment}, nil
}

func (s *service) submit(request *http.Request, secret string) (reply, error) {
	receipt, err := s.record(request, secret)
	var refusal *review.Refusal
	switch {
	case err == nil:
		s.verdicts.Increment(resultRecorded)
	case errors.As(err, &refusal):
		s.verdicts.Increment(string(refusal.Code))
	}
	return reply{http.StatusCreated, receipt}, err
}

func (s *service) record(request *http.Request, secret string) (review.Receipt, error) {
	ctx := request.Context()
	id, err := reviewID(request)
	if err != nil {
		return review.Receipt{}, err
	}
	subject, err := s.Store.CheckVerdictToken(ctx, secret, id)
	if err != nil {
		return review.Receipt{}, err
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return review.Receipt{}, unreadable(err)
	}
	report, err := review.ParseReport(body)
	if err != nil {
		return review.Receipt{}, err
	}
	live, err := s.GitHub.PullRequest(ctx, subject.Repository, subject.Number)
	if err != nil {
		s.Logger.WarnContext(ctx, "head not read before recording a verdict", "review", id, "error", err)
		return review.Receipt{}, review.Refuse(review.HeadUnknown, "GitHub did not say what the head is, try again")
	}
	head := store.LiveHead{HeadSHA: live.HeadSHA, BaseBranch: live.BaseBranch, Open: live.Open}
	expiresAt, err := s.Store.SubmitVerdict(ctx, secret, id, report, head, s.VerdictLifetime)
	if err != nil {
		return review.Receipt{}, err
	}
	s.Logger.InfoContext(ctx, "verdict recorded", "review", id, "repository", subject.Repository, "number", subject.Number, "head", subject.HeadSHA,
		"recommendation", report.Recommendation, "risk", report.Risk, "unchecked", len(report.Unchecked))
	return review.Receipt{ReviewID: id, Recommendation: report.Recommendation, Risk: report.Risk, Unchecked: report.Unchecked, ExpiresAt: expiresAt}, nil
}

func unreadable(err error) error {
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		return review.Refuse(review.TooLarge, fmt.Sprintf("a verdict has at most %d bytes", large.Limit))
	}
	return review.Refuse(review.Malformed, "the request body could not be read")
}

func reviewID(request *http.Request) (int64, error) {
	id, err := strconv.ParseInt(request.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, review.Refuse(review.ReviewUnknown, "there is no such review")
	}
	return id, nil
}

var statuses = map[review.RefusalCode]int{
	review.Unauthorized:     http.StatusUnauthorized,
	review.TooManyFailures:  http.StatusTooManyRequests,
	review.Busy:             http.StatusServiceUnavailable,
	review.ReviewUnknown:    http.StatusNotFound,
	review.ReviewTaken:      http.StatusConflict,
	review.TooManyClaims:    http.StatusConflict,
	review.WrongReview:      http.StatusForbidden,
	review.TokenUsed:        http.StatusConflict,
	review.TokenExpired:     http.StatusForbidden,
	review.ReviewVoid:       http.StatusConflict,
	review.WrongCommit:      http.StatusConflict,
	review.HeadMoved:        http.StatusConflict,
	review.HeadUnknown:      http.StatusServiceUnavailable,
	review.TooLarge:         http.StatusRequestEntityTooLarge,
	review.Malformed:        http.StatusUnprocessableEntity,
	review.UnsupportedMerge: http.StatusUnprocessableEntity,
}

// Problem is the body of every answer that is not a success.
type Problem struct {
	Error *review.Refusal `json:"error"`
}

func (s *service) refuse(writer http.ResponseWriter, request *http.Request, address string, err error) {
	var refusal *review.Refusal
	if !errors.As(err, &refusal) {
		s.Logger.ErrorContext(request.Context(), "runner request failed", "path", request.URL.Path, "error", err)
		send(writer, http.StatusInternalServerError, Problem{Error: review.Refuse(review.Internal, internalErrorMessage)})
		return
	}
	if refusal.Code == review.Unauthorized || refusal.Code == review.WrongReview {
		s.failures.record(address)
	}
	s.Logger.WarnContext(request.Context(), "runner request refused", "path", request.URL.Path, "address", address, "code", refusal.Code, "reason", refusal.Message)
	send(writer, statuses[refusal.Code], Problem{Error: refusal})
}

func send(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}
