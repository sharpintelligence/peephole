// Package upstream asks the registry of a package what it says about one
// version: when it was published, whether it was withdrawn or quickly
// replaced, and whether the pinned content is what it published.
package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	userAgent         = "peephole (+https://github.com/sharpintelligence/peephole)"
	maxResponseBytes  = 32 << 20
	quickReplacement  = 72 * time.Hour
	maxCachedReleases = 5000
)

// How old a registry's answer may be. A poll accepts one it got recently.
// Before a merge is requested every answer has to be new.
const (
	PollAnswerAge  = 30 * time.Minute
	MergeAnswerAge = 0
)

var (
	errMissing     = errors.New("the registry does not have it")
	errUnsupported = errors.New("the registry cannot be asked about it")
)

// GitHub is the part of the GitHub client used for upstream repositories.
type GitHub interface {
	Release(ctx context.Context, credentialRepository, upstream, tag string) (github.Release, error)
	Releases(ctx context.Context, credentialRepository, upstream string) ([]github.Release, error)
	TagCommit(ctx context.Context, credentialRepository, upstream, tag string) (string, error)
}

// Endpoints are the addresses of the public registries.
type Endpoints struct {
	NPM       string
	PyPI      string
	Crates    string
	GoProxy   string
	GoSum     string
	DockerHub string

	GitHubArchives string
}

// PublicEndpoints returns the well-known public registries.
func PublicEndpoints() Endpoints {
	return Endpoints{
		NPM: "https://registry.npmjs.org", PyPI: "https://pypi.org", Crates: "https://crates.io",
		GoProxy: "https://proxy.golang.org", GoSum: "https://sum.golang.org", DockerHub: "https://hub.docker.com",
		GitHubArchives: "https://codeload.github.com",
	}
}

// Resolver looks up releases and remembers the answers for a short time.
type Resolver struct {
	http      *http.Client
	github    GitHub
	endpoints Endpoints
	now       func() time.Time

	mutex   sync.Mutex
	answers map[string]facts.Release
}

// New returns a Resolver. The client must be safe to use with addresses taken from a pull request.
func New(client *http.Client, gitHub GitHub, endpoints Endpoints, now func() time.Time) *Resolver {
	return &Resolver{http: client, github: gitHub, endpoints: endpoints, now: now, answers: map[string]facts.Release{}}
}

// Resolve describes the release an update moves to, from an answer no older
// than maxAge. The returned release always says how far the lookup got; the
// error is for the operator's log. FirstSeenAt is left for the caller.
func (r *Resolver) Resolve(ctx context.Context, repository string, update facts.Update, maxAge time.Duration) (facts.Release, error) {
	key := cacheKey(repository, update)
	r.mutex.Lock()
	cached, found := r.answers[key]
	r.mutex.Unlock()
	asked := r.now()
	if found && asked.Sub(cached.CheckedAt) < maxAge {
		return cached, nil
	}
	release, err := r.lookup(ctx, repository, update)
	release.CheckedAt = asked
	switch {
	case err == nil:
		release.Availability = facts.Available
	case errors.Is(err, errMissing), errors.Is(err, github.ErrNotFound):
		release = facts.Release{Availability: facts.Missing, Source: release.Source, Content: facts.ContentUnverified, CheckedAt: asked}
	case errors.Is(err, errUnsupported):
		return facts.Release{Availability: facts.Unsupported, Source: release.Source, Content: facts.ContentUnverified, CheckedAt: asked}, nil
	default:
		return facts.Release{Availability: facts.Unreachable, Source: release.Source, Content: facts.ContentUnverified, CheckedAt: asked}, fmt.Errorf("look up %s %s: %w", update.Datasource, update.Package, err)
	}
	r.remember(key, release)
	return release, nil
}

func (r *Resolver) remember(key string, release facts.Release) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	if len(r.answers) >= maxCachedReleases {
		clear(r.answers)
	}
	r.answers[key] = release
}

func cacheKey(repository string, update facts.Update) string {
	parts := []string{repository, string(update.Datasource), update.Registry, update.Package, update.NewVersion, update.NewDigest}
	for _, hash := range update.Hashes {
		parts = append(parts, hash.Label, hash.Value)
	}
	return strings.Join(parts, "\x00")
}

func (r *Resolver) lookup(ctx context.Context, repository string, update facts.Update) (facts.Release, error) {
	switch update.Datasource {
	case facts.NPM:
		return r.npm(ctx, update)
	case facts.PyPI:
		return r.pypi(ctx, update)
	case facts.Crates:
		return r.crates(ctx, update)
	case facts.Go:
		return r.goModule(ctx, update)
	case facts.Container:
		return r.container(ctx, update)
	case facts.Helm:
		return r.helm(ctx, update)
	case facts.GitHub:
		return r.githubTag(ctx, repository, update)
	case facts.Unrecognised:
		return facts.Release{}, errUnsupported
	default:
		return facts.Release{}, errUnsupported
	}
}

type statusError int

func (e statusError) Error() string {
	return fmt.Sprintf("the registry answered %d", int(e))
}

func (r *Resolver) fetch(ctx context.Context, method, address string, header http.Header) (http.Header, []byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, address, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errUnsupported, err)
	}
	for name, values := range header {
		request.Header[name] = values
	}
	request.Header.Set("User-Agent", userAgent)
	response, err := r.http.Do(request)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > maxResponseBytes {
		return nil, nil, fmt.Errorf("%w: the answer is too large", errUnsupported)
	}
	switch response.StatusCode {
	case http.StatusOK:
		return response.Header, body, nil
	case http.StatusNotFound, http.StatusGone:
		return nil, nil, errMissing
	default:
		return response.Header, nil, statusError(response.StatusCode)
	}
}

func (r *Resolver) fetchJSON(ctx context.Context, address string, out any) error {
	_, body, err := r.fetch(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("malformed answer: %w", err)
	}
	return nil
}

func join(base string, segments ...string) string {
	escaped := []string{base}
	for _, segment := range segments {
		escaped = append(escaped, url.PathEscape(segment))
	}
	return strings.Join(escaped, "/")
}

type candidate struct {
	version string
	at      time.Time
}

// replacement returns the newest patch release that followed quickly after
// the given version, which usually means that version was broken.
func replacement(current string, published time.Time, candidates []candidate) string {
	base, valid := version.Parse(current)
	if !valid {
		return ""
	}
	best, name := base, ""
	for _, other := range candidates {
		parsed, ok := version.Parse(other.version)
		if !ok || parsed.Prerelease() || !parsed.SameMinor(base) || !parsed.SameFlavour(base) || parsed.Compare(best) <= 0 {
			continue
		}
		if gap := other.at.Sub(published); gap <= quickReplacement {
			best, name = parsed, other.version
		}
	}
	return name
}

func compareHashes(pinned []facts.Hash, published []string) facts.ContentState {
	if len(pinned) == 0 || len(published) == 0 {
		return facts.ContentUnverified
	}
	for _, hash := range pinned {
		matched := false
		for _, known := range published {
			matched = matched || hash.Value == known
		}
		if !matched {
			return facts.ContentDiffers
		}
	}
	return facts.ContentMatches
}

func compareDigest(pinned, published string) facts.ContentState {
	switch {
	case pinned == "" || published == "":
		return facts.ContentUnverified
	case pinned == published:
		return facts.ContentMatches
	default:
		return facts.ContentDiffers
	}
}
