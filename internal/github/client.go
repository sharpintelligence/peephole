// Package github reads pull requests, checks and releases from the GitHub API
// and writes peephole's own comments. It has no call that can merge or
// approve. Only Branches pushes, and only to branches under its prefix.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sharpintelligence/peephole/internal/privatehttp"
)

const (
	publicAPIHost      = "api.github.com"
	apiVersion         = "2022-11-28"
	mediaType          = "application/vnd.github+json"
	userAgent          = "peephole"
	requestTimeout     = 30 * time.Second
	maxResponseBytes   = 32 << 20
	maxErrorBytes      = 64 << 10
	maxPages           = 50
	pageSize           = 100
	secondaryLimitWait = time.Minute
	longestAskedWait   = time.Hour
	rateLimitPhrase    = "rate limit"
)

var (
	// ErrIncomplete means GitHub did not return everything that was asked for.
	ErrIncomplete = errors.New("incomplete data from GitHub")
	// ErrNotFound means the resource does not exist or is not visible.
	ErrNotFound = errors.New("not found on GitHub")
	// ErrUnexplained means that the checks are complete, but not who set the
	// statuses that failed. It comes with the checks.
	ErrUnexplained = errors.New("who set the failed statuses is not known")
	// ErrRewritten means that a branch does not contain a commit it had.
	ErrRewritten = errors.New("the branch was rewritten")

	repositoryName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)
	nextLink       = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)
)

// RateLimitError says until when no request may be sent.
type RateLimitError struct {
	Until time.Time
}

// Error implements error.
func (e *RateLimitError) Error() string {
	return "GitHub rate limit reached, waiting until " + e.Until.UTC().Format(time.RFC3339)
}

// StatusError is an unexpected HTTP status.
type StatusError struct {
	Status  int
	Message string
}

// Error implements error.
func (e *StatusError) Error() string {
	return fmt.Sprintf("GitHub answered %d: %s", e.Status, e.Message)
}

// Options configure a Client. HTTPClient and Now are optional.
type Options struct {
	APIURL      string
	Credentials Credentials
	HTTPClient  *http.Client
	Now         func() time.Time
}

// Client calls the GitHub API.
type Client struct {
	base        *url.URL
	credentials Credentials
	http        *http.Client
	now         func() time.Time
	cache       *conditionalCache

	mutex        sync.Mutex
	blockedUntil time.Time
	remaining    int
}

// New returns a Client for the API at options.APIURL.
func New(options Options) (*Client, error) {
	base, err := parseBaseURL(options.APIURL)
	if err != nil {
		return nil, err
	}
	client := &Client{base: base, credentials: options.Credentials, http: options.HTTPClient, now: options.Now, cache: newConditionalCache(), remaining: -1}
	if client.http == nil {
		client.http = &http.Client{Timeout: requestTimeout, Transport: privatehttp.NewTransport()}
	}
	if client.now == nil {
		client.now = time.Now
	}
	return client, nil
}

func parseBaseURL(raw string) (*url.URL, error) {
	base, err := url.Parse(strings.TrimSuffix(raw, "/"))
	if err != nil || base.Host == "" || base.Scheme != "https" && base.Scheme != "http" || base.RawQuery != "" {
		return nil, errors.New("invalid GitHub API URL")
	}
	return base, nil
}

// IsGitHubCom reports whether the client talks to github.com itself, where
// owner/name is the repository that github.com/owner/name names everywhere.
func (c *Client) IsGitHubCom() bool {
	return c.base.Scheme == "https" && strings.EqualFold(c.base.Host, publicAPIHost) && c.base.Path == ""
}

// ValidRepository reports whether name has the form owner/name.
func ValidRepository(name string) bool {
	return repositoryName.MatchString(name) && !strings.HasSuffix(name, "/.") && !strings.HasSuffix(name, "/..")
}

// Remaining returns the requests left in the current window, or -1 when unknown.
func (c *Client) Remaining() int {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.remaining
}

func (c *Client) endpoint(query url.Values, segments ...string) string {
	escaped := make([]string, len(segments))
	for index, segment := range segments {
		escaped[index] = url.PathEscape(segment)
	}
	address := c.base.String() + "/" + strings.Join(escaped, "/")
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	return address
}

func repositoryEndpoint(repository string, segments ...string) []string {
	owner, name, _ := strings.Cut(repository, "/")
	return append([]string{"repos", owner, name}, segments...)
}

func (c *Client) get(ctx context.Context, credentialRepository, address string, out any) (next string, err error) {
	cached, known := c.cache.load(address)
	header := http.Header{}
	if known {
		header.Set("If-None-Match", cached.etag)
	}
	received, err := c.send(ctx, credentialRepository, http.MethodGet, address, header, nil)
	if err != nil {
		return "", err
	}
	entry := cachedResponse{etag: received.header.Get("ETag"), link: received.header.Get("Link"), body: received.body}
	if received.status == http.StatusNotModified {
		entry = cached
	} else if entry.etag != "" {
		c.cache.store(address, entry)
	}
	if err := json.Unmarshal(entry.body, out); err != nil {
		return "", fmt.Errorf("%w: %w", ErrIncomplete, err)
	}
	return c.nextPage(entry.link)
}

func (c *Client) nextPage(link string) (string, error) {
	match := nextLink.FindStringSubmatch(link)
	if match == nil {
		return "", nil
	}
	if !strings.HasPrefix(match[1], c.base.String()+"/") {
		return "", fmt.Errorf("%w: next page is on another host", ErrIncomplete)
	}
	return match[1], nil
}

// eachPage calls read for every page until there are no more or read asks to stop.
func eachPage[Page any](ctx context.Context, c *Client, repository, address string, read func(Page) (done bool)) error {
	for range maxPages {
		var page Page
		next, err := c.get(ctx, repository, address, &page)
		if err != nil {
			return err
		}
		if read(page) || next == "" {
			return nil
		}
		address = next
	}
	return fmt.Errorf("%w: more than %d pages", ErrIncomplete, maxPages)
}

func (c *Client) write(ctx context.Context, repository, method, address string, in, out any) error {
	payload, err := json.Marshal(in)
	if err != nil {
		return err
	}
	received, err := c.send(ctx, repository, method, address, http.Header{"Content-Type": {"application/json"}}, payload)
	if err != nil {
		return err
	}
	return json.Unmarshal(received.body, out)
}

func (c *Client) send(ctx context.Context, repository, method, address string, header http.Header, payload []byte) (answer, error) {
	if err := c.waitForLimit(); err != nil {
		return answer{}, err
	}
	secret, err := c.credentials.Token(ctx, repository)
	if err != nil {
		return answer{}, err
	}
	received, err := exchange(ctx, c.http, method, address, secret, header, payload)
	if err != nil {
		return answer{}, err
	}
	if err := c.observe(received); err != nil {
		return answer{}, err
	}
	return received, nil
}

type answer struct {
	status int
	header http.Header
	body   []byte
}

func exchange(ctx context.Context, client *http.Client, method, address, bearer string, header http.Header, payload []byte) (answer, error) {
	request, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(payload))
	if err != nil {
		return answer{}, err
	}
	request.Header.Set("Accept", mediaType)
	for name, values := range header {
		request.Header[name] = values
	}
	request.Header.Set("Authorization", "Bearer "+bearer)
	request.Header.Set("X-GitHub-Api-Version", apiVersion)
	request.Header.Set("User-Agent", userAgent)
	response, err := client.Do(request)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return answer{}, err
	}
	if len(body) > maxResponseBytes {
		return answer{}, fmt.Errorf("%w: response is too large", ErrIncomplete)
	}
	return answer{status: response.StatusCode, header: response.Header, body: body}, nil
}

func (c *Client) waitForLimit() error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.now().Before(c.blockedUntil) {
		return &RateLimitError{Until: c.blockedUntil}
	}
	return nil
}

func (c *Client) observe(received answer) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	remaining, err := strconv.Atoi(received.header.Get("X-RateLimit-Remaining"))
	if err == nil {
		c.remaining = remaining
	}
	exhausted := err == nil && remaining == 0
	if exhausted {
		c.blockedUntil = c.limitReset(received)
	}
	if received.status < http.StatusBadRequest {
		return nil
	}
	failure := &StatusError{Status: received.status, Message: errorMessage(received.body)}
	limited := received.status == http.StatusTooManyRequests ||
		received.status == http.StatusForbidden && (exhausted || received.header.Get("Retry-After") != "" || strings.Contains(strings.ToLower(failure.Message), rateLimitPhrase))
	switch {
	case limited:
		c.blockedUntil = c.limitReset(received)
		return &RateLimitError{Until: c.blockedUntil}
	case received.status == http.StatusNotFound, received.status == http.StatusGone:
		return fmt.Errorf("%w: %w", ErrNotFound, failure)
	default:
		return failure
	}
}

func (c *Client) limitReset(received answer) time.Time {
	now := c.now()
	if wait := AskedWait(received.header, now); wait > 0 {
		return now.Add(wait)
	}
	seconds, _ := strconv.ParseInt(received.header.Get("X-RateLimit-Reset"), 10, 64)
	if reset := time.Unix(seconds, 0); received.header.Get("X-RateLimit-Remaining") == "0" && reset.After(now) {
		return reset
	}
	return now.Add(secondaryLimitWait)
}

// AskedWait returns how long the Retry-After header of an answer asks to wait,
// in seconds or until a date, and nothing if it asks for no wait that can be
// understood. No server can ask for more than an hour.
func AskedWait(header http.Header, now time.Time) time.Duration {
	asked := header.Get("Retry-After")
	if date, err := http.ParseTime(asked); err == nil {
		return min(max(date.Sub(now), 0), longestAskedWait)
	}
	seconds, _ := strconv.Atoi(asked)
	return time.Duration(min(max(seconds, 0), int(longestAskedWait/time.Second))) * time.Second
}

func errorMessage(body []byte) string {
	var payload struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body[:min(len(body), maxErrorBytes)], &payload); err != nil {
		return "no message"
	}
	return payload.Message
}
