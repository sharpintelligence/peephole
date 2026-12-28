// Package upstream asks the registry of an image, chart, Go module, GitHub
// Action, tool or package of pypi.org what it says about one version: when it
// was published, whether it was withdrawn or quickly replaced, and whether the
// pinned content is what it published.
package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/pypi"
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
	errDenied      = fmt.Errorf("%w: no anonymous access", errUnsupported)
	errTooLarge    = errors.New("the answer is too large")
)

// DockerHub is the address of the API that knows when a tag was pushed.
const DockerHub = "https://hub.docker.com"

// Resolver looks up releases and remembers the answers for a short time.
type Resolver struct {
	http      *http.Client
	dockerHub string
	actions   Actions
	modules   *gomodule.Client
	owners    Repositories
	ownerOf   func(facts.Update) (name string, known bool)
	packages  *pypi.Client
	hosted    HostedDownloads
	moves     func(facts.Update) bool
	now       func() time.Time

	mutex   sync.Mutex
	answers map[string]facts.Release
	indexes map[string][]platformManifest
	lists   map[imageName]tagList
}

// New returns a Resolver. The client must be safe to use with addresses taken from a pull request.
func New(client *http.Client, dockerHub string, now func() time.Time) *Resolver {
	return &Resolver{http: client, dockerHub: dockerHub, now: now, moves: func(facts.Update) bool { return false }, answers: map[string]facts.Release{}, indexes: map[string][]platformManifest{}, lists: map[imageName]tagList{}}
}

// WithModules lets the resolver look up Go modules. Without it they are unsupported.
func (r *Resolver) WithModules(client *gomodule.Client) *Resolver {
	r.modules = client
	return r
}

// Repositories says which repository a name stands for on github.com.
type Repositories interface {
	Repository(ctx context.Context, name string) (github.Repository, error)
}

// WithReleaseRepositories has the resolver say which repository stands behind
// the name that nameOf gives for a Go module or a package of pypi.org. The
// answers must come from github.com itself, because on another GitHub the same
// name is another repository.
func (r *Resolver) WithReleaseRepositories(repositories Repositories, nameOf func(facts.Update) (name string, known bool)) *Resolver {
	r.owners, r.ownerOf = repositories, nameOf
	return r
}

// WithMovingTags names the updates to a tag of two numbers of which the
// operator says that it moves. The content of such a tag is not compared with
// its longer release, so a registry that fails then cannot hold the update.
func (r *Resolver) WithMovingTags(moves func(facts.Update) bool) *Resolver {
	r.moves = moves
	return r
}

// HostedDownloads compares files that a Dockerfile downloads from other hosts
// than github.com with what the project of the tool states and signs. A problem
// says what differs, or that nobody can tell, and an error that the answer is
// not known yet.
type HostedDownloads interface {
	JudgeDownloads(ctx context.Context, update facts.Update, files []facts.LockedArtifact) (problem string, err error)
}

// WithHostedDownloads lets the resolver compare such files. Without it every
// one of them differs.
func (r *Resolver) WithHostedDownloads(judge HostedDownloads) *Resolver {
	r.hosted = judge
	return r
}

// Resolve describes the release an update moves to, from an answer no older
// than maxAge. The returned release always says how far the lookup got; the
// error is for the operator's log. Sightings are left for the caller, who has
// to record ServedDigest. It is set even if a later step of the lookup failed.
// A version that pypi.org does not have is missing and differs from what the
// lock file names, and that answer is not remembered, so that every poll asks again.
func (r *Resolver) Resolve(ctx context.Context, update facts.Update, maxAge time.Duration) (facts.Release, error) {
	key := cacheKey(update)
	r.mutex.Lock()
	cached := r.answers[key]
	r.mutex.Unlock()
	asked := r.now()
	if asked.Sub(cached.OldestAnswer()) < maxAge {
		return cached, nil
	}
	release, err := r.lookup(ctx, update, maxAge)
	release.CheckedAt = asked
	var unlisted *unlistedError
	switch {
	case err == nil:
		release.Availability = facts.Available
	case errors.As(err, &unlisted):
		release.Availability = facts.Available
		r.remember(key, release)
		return release, fmt.Errorf("look up %s %s: %w", update.Datasource, update.Package, err)
	case errors.Is(err, errNotPublished):
		return facts.Release{Availability: facts.Missing, Source: release.Source, Content: facts.ContentDiffers, CheckedAt: asked}, nil
	case errors.Is(err, errMissing):
		release = facts.Release{Availability: facts.Missing, Source: release.Source, Content: facts.ContentUnverified, CheckedAt: asked}
	case errors.Is(err, errUnsupported):
		return facts.Release{Availability: facts.Unsupported, Source: release.Source, Content: facts.ContentUnverified, CheckedAt: asked, ServedDigest: release.ServedDigest, NotServed: release.NotServed}, nil
	default:
		return facts.Release{Availability: facts.Unreachable, Source: release.Source, Content: facts.ContentUnverified, CheckedAt: asked, ServedDigest: release.ServedDigest, NotServed: release.NotServed, Files: release.Files}, fmt.Errorf("look up %s %s: %w", update.Datasource, update.Package, err)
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

func cacheKey(update facts.Update) string {
	parts := []string{string(update.Datasource), update.Registry, update.Package, update.NewVersion, update.NewDigest, strconv.FormatBool(update.WasGone)}
	for _, artifact := range update.LockedArtifacts {
		parts = append(parts, artifact.Platform, artifact.File, strconv.Itoa(artifact.Line), artifact.URL, artifact.APIURL, artifact.Checksum, artifact.OldChecksum)
		if artifact.Hosted() {
			parts = append(parts, update.OldVersion)
		}
	}
	return strings.Join(parts, "\x00")
}

func (r *Resolver) lookup(ctx context.Context, update facts.Update, maxAge time.Duration) (facts.Release, error) {
	if update.Datasource == facts.Container {
		return r.container(ctx, update, maxAge)
	}
	if update.Datasource == facts.Helm {
		return r.helm(ctx, update)
	}
	if update.Datasource == facts.GitHubActions && r.actions != nil {
		return r.action(ctx, update)
	}
	if update.Datasource == facts.GitHubReleases && update.Tool != nil && r.actions != nil {
		return r.tool(ctx, update)
	}
	if update.Datasource == facts.Go && r.modules != nil {
		return r.goModule(ctx, update)
	}
	if update.Datasource == facts.PyPI && r.packages != nil {
		return r.pythonPackage(ctx, update)
	}
	return facts.Release{}, errUnsupported
}

// releaseRepository returns GitHub's number for the repository that publishes a
// module or a package. It also counts when GitHub gives the repository another
// name by now, so that somebody who takes over the old name later is noticed.
// Without an answer that has a number the lookup fails. There is none if the
// repository is not known, or is private or gone.
func (r *Resolver) releaseRepository(ctx context.Context, update facts.Update) (int64, error) {
	if r.owners == nil {
		return 0, nil
	}
	name, known := r.ownerOf(update)
	if !known {
		return 0, nil
	}
	repository, err := r.owners.Repository(ctx, name)
	switch {
	case errors.Is(err, github.ErrNotFound):
		return 0, nil
	case err != nil:
		return 0, err
	case repository.ID == 0:
		return 0, fmt.Errorf("%w: the repository %s has no number", github.ErrIncomplete, name)
	default:
		return repository.ID, nil
	}
}

type statusError int

func (e statusError) Error() string {
	return fmt.Sprintf("the registry answered %d", int(e))
}

func (r *Resolver) fetch(ctx context.Context, address string, header http.Header) (http.Header, []byte, error) {
	answered, body, err := r.fetchUpTo(ctx, http.MethodGet, address, header, maxResponseBytes)
	if errors.Is(err, errTooLarge) {
		err = fmt.Errorf("%w: %w", errUnsupported, err)
	}
	return answered, body, err
}

func (r *Resolver) fetchUpTo(ctx context.Context, method, address string, header http.Header, limit int) (http.Header, []byte, error) {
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
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > limit {
		return nil, nil, errTooLarge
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
	_, body, err := r.fetch(ctx, address, nil)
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
func replacement(current string, published time.Time, candidates []candidate) (name string, at *time.Time) {
	base, _ := version.Parse(current)
	best := base
	for _, other := range candidates {
		parsed, _ := version.Parse(other.version)
		if !parsed.SameMinor(base) || !parsed.SameFlavour(base) || parsed.Compare(best) <= 0 {
			continue
		}
		if gap := other.at.Sub(published); gap <= quickReplacement {
			best, name, at = parsed, other.version, &other.at
		}
	}
	return name, at
}

// CompareDigest compares the digest a change pins with the one a version serves.
func CompareDigest(pinned, published string) facts.ContentState {
	switch {
	case pinned == "" || published == "":
		return facts.ContentUnverified
	case pinned == published:
		return facts.ContentMatches
	default:
		return facts.ContentDiffers
	}
}
