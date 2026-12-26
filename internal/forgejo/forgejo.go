// Package forgejo reads the releases and git tags of public repositories on a
// Forgejo server. The host comes from the operator's policy and from nowhere
// else. No credentials are sent and no redirect is followed, and what the
// server says about itself is compared with what was asked for.
package forgejo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
)

const (
	maxAnswerBytes = 4 << 20
	userAgent      = "peephole (+https://github.com/sharpintelligence/peephole)"
	jsonContent    = "application/json"
	secureScheme   = "https://"
	apiPath        = "/api/v1/repos/"
	tagReference   = "refs/tags/"
	objectCommit   = "commit"
	objectTag      = "tag"
	firstRedirect  = http.StatusMultipleChoices
	firstFailure   = http.StatusBadRequest
	unstatedWait   = time.Minute
)

// ErrRedirected means the server sent a redirect in place of the repository,
// as it does after a rename. It is not followed: the operator named one
// repository, and where the server sends a reader next is not theirs to say.
var ErrRedirected = errors.New("the server answers with a redirect, which is not followed")

var (
	errRedirect   = errors.New("redirect")
	errNotFound   = failure{text: "not found on the server", kind: github.ErrNotFound}
	errIncomplete = failure{text: "incomplete answer of the server", kind: github.ErrIncomplete}
	objectName    = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
)

// failure is what callers know as an error of the GitHub client, worded for
// a server that is not GitHub.
type failure struct {
	text string
	kind error
}

func (f failure) Error() string { return f.text }

func (f failure) Is(target error) bool { return target == f.kind }

// LimitError says until when a host is not asked again, because it answered
// that it got too many requests. It passes by itself, and it is not the limit
// of GitHub, which stops every poll.
type LimitError struct {
	Host  string
	Until time.Time
}

// Error implements error.
func (e *LimitError) Error() string {
	return fmt.Sprintf("%s got too many requests and is not asked again before %s", e.Host, e.Until.UTC().Format(time.RFC3339))
}

// Client reads Forgejo servers without credentials. A host that answers with
// status 429 is left alone for as long as its Retry-After asks, an hour at
// most, or for a minute if it does not say. Now is optional.
type Client struct {
	HTTP *http.Client
	Now  func() time.Time

	mutex   sync.Mutex
	blocked map[string]time.Time
}

// NewClient returns a client that only speaks HTTPS, only connects to public
// addresses and ignores proxy settings.
func NewClient() *Client {
	return &Client{HTTP: guardedhttp.NewClient()}
}

// Repository reads one repository. It is github.ErrNotFound if the server
// does not have it, answers for another name, or answers with a redirect,
// which is ErrRedirected as well.
func (c *Client) Repository(ctx context.Context, host, name string) (github.Repository, error) {
	var found struct {
		FullName string `json:"full_name"`
		Private  *bool  `json:"private"`
	}
	err := c.get(ctx, host, &found, repositoryPath(name))
	switch {
	case errors.Is(err, errRedirect):
		return github.Repository{}, fmt.Errorf("read repository %s on %s: %w: %w", name, host, errNotFound, ErrRedirected)
	case err != nil:
		return github.Repository{}, fmt.Errorf("read repository %s on %s: %w", name, host, err)
	case !strings.EqualFold(found.FullName, name):
		return github.Repository{}, fmt.Errorf("read repository %s on %s: %w: the server answered for %q", name, host, errNotFound, found.FullName)
	}
	return github.Repository{FullName: found.FullName, Public: found.Private != nil && !*found.Private}, nil
}

// Tags lists the git tags of a repository that start with prefix. Object is
// what a tag points to: a commit, or the tag object of an annotated tag. An
// answer with anything else in it is github.ErrIncomplete.
func (c *Client) Tags(ctx context.Context, host, name, prefix string) ([]github.Tag, error) {
	type reference struct {
		Ref    string `json:"ref"`
		Object struct {
			Type string `json:"type"`
			SHA  string `json:"sha"`
		} `json:"object"`
	}
	var answer json.RawMessage
	err := c.get(ctx, host, &answer, repositoryPath(name, "git", "refs", "tags", prefix))
	if errors.Is(err, github.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list tags of %s on %s: %w", name, host, err)
	}
	if bytes.HasPrefix(bytes.TrimSpace(answer), []byte("{")) {
		answer = bytes.Join([][]byte{[]byte("["), answer, []byte("]")}, nil)
	}
	var references []reference
	if err := json.Unmarshal(answer, &references); err != nil {
		return nil, fmt.Errorf("list tags of %s on %s: %w", name, host, err)
	}
	tags := make([]github.Tag, 0, len(references))
	for _, found := range references {
		rest, matches := strings.CutPrefix(found.Ref, tagReference+prefix)
		known := found.Object.Type == objectCommit || found.Object.Type == objectTag
		if !matches || !known || !objectName.MatchString(found.Object.SHA) {
			return nil, fmt.Errorf("list tags of %s on %s: %w: %q is not a tag that starts with %q and points to a commit or a tag", name, host, errIncomplete, found.Ref, prefix)
		}
		tags = append(tags, github.Tag{Name: prefix + rest, Object: found.Object.SHA})
	}
	return tags, nil
}

// Release returns the release for a tag. Its address is built here from what
// was asked for, and is not the one the server names. A server that answers
// with the release of another tag, as Forgejo does for a tag that differs
// only in case, has no release for this one: that is github.ErrNotFound.
func (c *Client) Release(ctx context.Context, host, name, tag string) (github.Release, error) {
	var found struct {
		Tag   string `json:"tag_name"`
		Draft *bool  `json:"draft"`
		Body  string `json:"body"`
	}
	if err := c.get(ctx, host, &found, repositoryPath(name, "releases", "tags", tag)); err != nil {
		return github.Release{}, fmt.Errorf("read release %s of %s on %s: %w", tag, name, host, err)
	}
	switch {
	case found.Draft == nil:
		return github.Release{}, fmt.Errorf("read release %s of %s on %s: %w: the server does not say whether it is a draft", tag, name, host, errIncomplete)
	case found.Tag != tag:
		return github.Release{}, fmt.Errorf("read release %s of %s on %s: %w: the server answered with the release %q", tag, name, host, errNotFound, found.Tag)
	case *found.Draft:
		return github.Release{}, fmt.Errorf("read release %s of %s on %s: %w: it is a draft", tag, name, host, errIncomplete)
	}
	owner, repository, _ := strings.Cut(name, "/")
	address := secureScheme + host + "/" + url.PathEscape(owner) + "/" + url.PathEscape(repository) + "/releases/tag/" + url.PathEscape(tag)
	return github.Release{Tag: found.Tag, URL: address, Body: found.Body}, nil
}

func repositoryPath(name string, segments ...string) string {
	owner, repository, _ := strings.Cut(name, "/")
	escaped := []string{url.PathEscape(owner), url.PathEscape(repository)}
	for _, segment := range segments {
		escaped = append(escaped, url.PathEscape(segment))
	}
	return apiPath + strings.Join(escaped, "/")
}

func (c *Client) now() time.Time {
	if c.Now == nil {
		return time.Now()
	}
	return c.Now()
}

func (c *Client) waitForLimit(host string) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if until := c.blocked[host]; c.now().Before(until) {
		return &LimitError{Host: host, Until: until}
	}
	return nil
}

func (c *Client) block(host string, header http.Header) error {
	now := c.now()
	wait := github.AskedWait(header, now)
	if wait == 0 {
		wait = unstatedWait
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.blocked == nil {
		c.blocked = map[string]time.Time{}
	}
	c.blocked[host] = now.Add(wait)
	return &LimitError{Host: host, Until: c.blocked[host]}
}

func (c *Client) get(ctx context.Context, host string, out any, path string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, secureScheme+host+path, nil)
	if err != nil {
		return err
	}
	if request.URL.Host != host || request.URL.User != nil {
		return fmt.Errorf("%q is not a host", host)
	}
	if err := c.waitForLimit(host); err != nil {
		return err
	}
	request.Header.Set("Accept", jsonContent)
	request.Header.Set("User-Agent", userAgent)
	client := *c.HTTP
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	switch status := response.StatusCode; {
	case status == http.StatusNotFound:
		return errNotFound
	case status >= firstRedirect && status < firstFailure:
		return fmt.Errorf("%w: status %d", errRedirect, status)
	case status == http.StatusTooManyRequests:
		return c.block(host, response.Header)
	case status != http.StatusOK:
		return fmt.Errorf("status %d", status)
	}
	if kind, _, err := mime.ParseMediaType(response.Header.Get("Content-Type")); err != nil || kind != jsonContent {
		return fmt.Errorf("the answer is %q and not JSON", response.Header.Get("Content-Type"))
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxAnswerBytes {
		return fmt.Errorf("%w: it is too large", errIncomplete)
	}
	return json.Unmarshal(body, out)
}
