package pinfix

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
)

func TestTransient(t *testing.T) {
	t.Parallel()
	timeout := &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}
	for name, test := range map[string]struct {
		err  error
		want bool
	}{
		"nothing":                              {nil, false},
		"sources that disagree":                {ErrMismatch, false},
		"a signature that does not verify":     {ErrSignature, false},
		"a signature of another kind":          {ErrUnverifiable, false},
		"no checksum file":                     {ErrNoChecksums, false},
		"an address that cannot be worked out": {ErrUnplaced, false},
		"a file too large to read":             {fmt.Errorf("role.yml: %w", ErrTooLarge), false},
		"files not uploaded yet":               {fmt.Errorf("line 3: %w", ErrNotUploaded), true},
		"an invalid rule":                      {ErrRule, false},
		"a branch that is not peephole's":      {github.ErrNotOwnBranch, false},
		"a missing release":                    {github.ErrNotFound, false},
		"no credentials":                       {github.ErrCredentials, false},
		"a refused address":                    {guardedhttp.ErrRefused, false},
		"a refusal beside a timeout":           {errors.Join(context.DeadlineExceeded, fmt.Errorf("line 3: %w", ErrMismatch)), false},
		"a refusal inside a network error":     {&net.OpError{Op: "dial", Err: guardedhttp.ErrRefused}, false},
		"a certificate inside a network error": {&net.OpError{Op: "dial", Err: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}}, false},
		"a missing release beside a 502":       {errors.Join(&github.StatusError{Status: http.StatusBadGateway}, github.ErrNotFound), false},
		"GitHub answers 500":                   {&github.StatusError{Status: http.StatusInternalServerError}, true},
		"GitHub answers 502":                   {fmt.Errorf("push: %w", &github.StatusError{Status: http.StatusBadGateway}), true},
		"GitHub answers 429":                   {&github.StatusError{Status: http.StatusTooManyRequests}, true},
		"GitHub answers 408":                   {&github.StatusError{Status: http.StatusRequestTimeout}, true},
		"GitHub answers 403":                   {&github.StatusError{Status: http.StatusForbidden}, false},
		"GitHub answers 404":                   {&github.StatusError{Status: http.StatusNotFound}, false},
		"GitHub answers 422":                   {&github.StatusError{Status: http.StatusUnprocessableEntity}, false},
		"a download answers 503":               {fmt.Errorf("download x: %w", &DownloadStatusError{Status: http.StatusServiceUnavailable}), true},
		"a download answers 429":               {&DownloadStatusError{Status: http.StatusTooManyRequests}, true},
		"a download answers 404":               {&DownloadStatusError{Status: http.StatusNotFound}, false},
		"a download answers 403":               {&DownloadStatusError{Status: http.StatusForbidden}, false},
		"the rate limit":                       {fmt.Errorf("release: %w", &github.RateLimitError{Until: time.Now()}), true},
		"the budget ran out":                   {fmt.Errorf("download x: %w", context.DeadlineExceeded), true},
		"shutdown":                             {context.Canceled, false},
		"a network operation that failed":      {&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, true},
		"a network timeout":                    {&url.Error{Op: "Get", URL: "https://example.com", Err: timeout}, true},
		"a name that does not resolve for now": {&net.DNSError{Err: "timeout", IsTimeout: true}, true},
		"a name that does not exist":           {&net.DNSError{Err: "no such host", IsNotFound: true}, false},
		"a connection that was reset":          {fmt.Errorf("read: %w", syscall.ECONNRESET), true},
		"a body that ended early":              {fmt.Errorf("download x: %w", io.ErrUnexpectedEOF), true},
		"a body that ended":                    {io.EOF, false},
		"a request without an answer":          {fmt.Errorf("download x: %w", &url.Error{Op: "Get", URL: "https://example.com", Err: io.EOF}), true},
		"a request that failed otherwise":      {&url.Error{Op: "Get", URL: "https://example.com", Err: errors.New("invented")}, false},
		"a refusal beside a hang-up":           {errors.Join(&url.Error{Op: "Get", URL: "https://example.com", Err: io.EOF}, ErrMismatch), false},
		"a file too large":                     {errors.New("larger than 5 bytes"), false},
		"an error nobody listed":               {errors.New("invented"), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := Transient(test.err); got != test.want {
				t.Errorf("Transient(%v) = %v, want %v", test.err, got, test.want)
			}
		})
	}
}

// rerouted sends every download to another server, by the path of its address.
type rerouted struct {
	HTTPDownloads
	base string
}

func (r rerouted) address(address string) string {
	parsed, err := url.Parse(address)
	if err != nil {
		return address
	}
	return r.base + parsed.Path
}

func (r rerouted) Fetch(ctx context.Context, address string, limit int64) ([]byte, error) {
	return r.HTTPDownloads.Fetch(ctx, r.address(address), limit)
}

func (r rerouted) Digest(ctx context.Context, address string, limit int64) (string, error) {
	return r.HTTPDownloads.Digest(ctx, r.address(address), limit)
}

func (r rerouted) Stream(ctx context.Context, address string, limit int64, to io.Writer) error {
	return r.HTTPDownloads.Stream(ctx, r.address(address), limit, to)
}

// TestTransientJudgesWhatRealClientsReturn plans the fix for grype with
// downloads that fail on the way, so that an error that loses its cause
// between the client and the caller shows here.
func TestTransientJudgesWhatRealClientsReturn(t *testing.T) {
	t.Parallel()
	const release = "/anchore/grype/releases/download/v0.124.0/"
	files := map[string][]byte{}
	for _, name := range []string{grypeChecksums, grypeChecksums + ".sigstore.json"} {
		files[release+name] = recorded(t, "grype-0.124.0/"+name)
	}
	recordedFile := func(writer http.ResponseWriter, request *http.Request) bool {
		content, isRecorded := files[request.URL.Path]
		if isRecorded {
			_, _ = writer.Write(content)
		}
		return isRecorded
	}
	answering := func(status int) http.HandlerFunc {
		return func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(status) }
	}
	cutOff := func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Length", "1000")
		_, _ = io.WriteString(writer, "the first bytes")
		_ = http.NewResponseController(writer).Flush()
		panic(http.ErrAbortHandler)
	}
	hangUp := func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	silent := func(_ http.ResponseWriter, request *http.Request) { <-request.Context().Done() }
	afterTheChecksums := func(next http.HandlerFunc) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			if !recordedFile(writer, request) {
				next(writer, request)
			}
		}
	}
	plain := func(server *httptest.Server) (*http.Client, string) { return server.Client(), server.URL }
	for name, test := range map[string]struct {
		serve   http.HandlerFunc
		secure  bool
		connect func(server *httptest.Server) (*http.Client, string)
		want    bool
		is      error
	}{
		"a checksum file answers 502":           {serve: answering(http.StatusBadGateway), connect: plain, want: true},
		"a checksum file answers 404":           {serve: answering(http.StatusNotFound), connect: plain},
		"a download answers 503":                {serve: afterTheChecksums(answering(http.StatusServiceUnavailable)), connect: plain, want: true},
		"a download answers 403":                {serve: afterTheChecksums(answering(http.StatusForbidden)), connect: plain},
		"a checksum file is cut off":            {serve: cutOff, connect: plain, want: true, is: io.ErrUnexpectedEOF},
		"a download is cut off":                 {serve: afterTheChecksums(cutOff), connect: plain, want: true, is: io.ErrUnexpectedEOF},
		"the server hangs up before it answers": {serve: hangUp, connect: plain, want: true, is: io.EOF},
		"a download is larger than the limit": {serve: func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = writer.Write(make([]byte, maxChecksumFileBytes+1))
		}, connect: plain},
		"the client gives up waiting": {serve: silent, want: true, connect: func(server *httptest.Server) (*http.Client, string) {
			client := server.Client()
			client.Timeout = 50 * time.Millisecond
			return client, server.URL
		}},
		"the client gives up in the middle of a download": {serve: afterTheChecksums(silent), want: true, connect: func(server *httptest.Server) (*http.Client, string) {
			client := server.Client()
			client.Timeout = 500 * time.Millisecond
			return client, server.URL
		}},
		"nothing listens": {serve: silent, want: true, connect: func(*httptest.Server) (*http.Client, string) {
			return &http.Client{}, "http://127.0.0.1:1"
		}},
		"a certificate nobody vouches for": {serve: answering(http.StatusBadGateway), secure: true, connect: func(server *httptest.Server) (*http.Client, string) {
			return &http.Client{}, server.URL
		}},
		"the guarded client refuses an address that is not public": {serve: answering(http.StatusBadGateway), secure: true, is: guardedhttp.ErrRefused, connect: func(server *httptest.Server) (*http.Client, string) {
			return guardedhttp.NewClient(), server.URL
		}},
		"the guarded client refuses plain HTTP": {serve: answering(http.StatusBadGateway), is: guardedhttp.ErrRefused, connect: func(server *httptest.Server) (*http.Client, string) {
			return guardedhttp.NewClient(), server.URL
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewUnstartedServer(test.serve)
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			if test.secure {
				server.StartTLS()
			} else {
				server.Start()
			}
			t.Cleanup(server.Close)
			client, base := test.connect(server)
			planner := Planner{Files: grypeFiles(t), Resolver: grypeResolver(t), Prefix: "agent/peephole/"}
			planner.Resolver.Downloads = rerouted{HTTPDownloads: HTTPDownloads{Client: client}, base: base}
			_, _, err := planner.Plan(t.Context(), grypePull())
			if err == nil || test.is != nil && !errors.Is(err, test.is) {
				t.Fatalf("err = %v", err)
			}
			if got := Transient(err); got != test.want {
				t.Errorf("Transient(%v) = %v, want %v", err, got, test.want)
			}
		})
	}
}
