package pinfix

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"syscall"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
)

// RetryTransient is how long a pull request's commit is left alone after the
// first failure that can pass by itself. Each further one doubles the wait,
// up to RetryAfter.
const RetryTransient = 10 * time.Minute

// DownloadStatusError is an answer to a download other than 200.
type DownloadStatusError struct {
	Status int
}

// Error implements error.
func (e *DownloadStatusError) Error() string {
	return fmt.Sprintf("answered %d", e.Status)
}

// Is makes an answer of 404 match ErrAbsent.
func (e *DownloadStatusError) Is(target error) bool {
	return target == ErrAbsent && e.Status == http.StatusNotFound
}

// ErrNotUploaded means that a new release lacks a file that the release
// before it makes likely to follow.
var ErrNotUploaded = errors.New("the release is new and has not all its files yet")

var (
	judgements = []error{
		ErrMismatch, ErrSignature, ErrUnverifiable, ErrNoChecksums, ErrUnplaced, ErrTooLarge, ErrRule, ErrHostedSignature, ErrCombined, ErrNotes,
	}
	refusals = slices.Concat(judgements, []error{github.ErrNotOwnBranch, github.ErrNotFound, github.ErrCredentials, guardedhttp.ErrRefused})
)

// judgementError is a refusal that rests on what was read, and that no caller
// needs to tell from another.
type judgementError struct {
	cause error
}

func (e judgementError) Error() string { return e.cause.Error() }

func (e judgementError) Unwrap() error { return e.cause }

func refuse(format string, values ...any) error {
	return judgementError{cause: fmt.Errorf(format, values...)}
}

// refusesCommit reports whether err says that a commit gets no fix, by what
// the repository, the releases and the downloads hold. A failure to read them,
// and any error that is not listed, says nothing about the commit. Neither does
// github.ErrNotFound, except for a release, where Resolver makes it a refusal.
func refusesCommit(err error) bool {
	if Transient(err) || errors.Is(err, errNoTrust) {
		return false
	}
	var judged judgementError
	var answered *DownloadStatusError
	return errors.As(err, &judged) || errors.As(err, &answered) || errors.Is(err, guardedhttp.ErrRefused) ||
		slices.ContainsFunc(judgements, func(judgement error) bool { return errors.Is(err, judgement) })
}

// Transient reports whether err is a failure of the network that can pass by
// itself: a timeout, a broken connection, a server that hangs up before it
// answers, GitHub's rate limit, or an answer of 408, 429 or 500 and above. So
// can ErrNotUploaded. A
// refusal is never transient, whatever is wrapped beside it, and neither is a
// certificate that does not verify or an error that is not in this list.
func Transient(err error) bool {
	if refused(err) {
		return false
	}
	var limited *github.RateLimitError
	var status *github.StatusError
	var download *DownloadStatusError
	var network net.Error
	var operation *net.OpError
	var request *url.Error
	switch {
	case errors.Is(err, ErrNotUploaded), errors.As(err, &limited), errors.Is(err, context.DeadlineExceeded), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET):
		return true
	case errors.As(err, &status):
		return passes(status.Status)
	case errors.As(err, &download):
		return passes(download.Status)
	case errors.As(err, &operation):
		return true
	case errors.As(err, &request) && errors.Is(request.Err, io.EOF):
		return true
	case errors.As(err, &network):
		return network.Timeout()
	default:
		return false
	}
}

func refused(err error) bool {
	var certificate *tls.CertificateVerificationError
	return errors.As(err, &certificate) || slices.ContainsFunc(refusals, func(refusal error) bool { return errors.Is(err, refusal) })
}

func passes(status int) bool {
	return status >= http.StatusInternalServerError || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests
}
