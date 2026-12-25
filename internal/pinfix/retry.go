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

var refusals = []error{
	ErrMismatch, ErrSignature, ErrUnverifiable, ErrNoChecksums, ErrUnplaced, ErrTooLarge, ErrRule,
	github.ErrNotOwnBranch, github.ErrNotFound, github.ErrCredentials, guardedhttp.ErrRefused,
}

// Transient reports whether err is a failure of the network that can pass by
// itself: a timeout, a broken connection, a server that hangs up before it
// answers, GitHub's rate limit, or an answer of 408, 429 or 500 and above. A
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
	case errors.As(err, &limited), errors.Is(err, context.DeadlineExceeded), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET):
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
	for _, refusal := range refusals {
		if errors.Is(err, refusal) {
			return true
		}
	}
	var certificate *tls.CertificateVerificationError
	return errors.As(err, &certificate)
}

func passes(status int) bool {
	return status >= http.StatusInternalServerError || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests
}
