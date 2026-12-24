package gomodule

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// Addresses of the public services.
const (
	PublicProxy            = "https://proxy.golang.org"
	PublicChecksumDatabase = "https://sum.golang.org"
)

const (
	userAgent          = "peephole (+https://github.com/sharpintelligence/peephole)"
	maxResponseBytes   = 16 << 20
	maxRememberedBytes = 64 << 20
	maxModuleFileBytes = 1 << 20
	maxModulesInGraph  = 10000
	moduleFileName     = "go.mod"
)

var (
	// ErrMissing means that a public service does not know the module or version.
	ErrMissing = errors.New("not a public module version")
	// ErrPrivate means that a module may be private, so nobody was asked about it.
	ErrPrivate = errors.New("the module may be private, so no public service was asked about it")
)

var (
	errTooLarge        = errors.New("a service answered with too much data")
	errOtherModuleFile = errors.New("the proxy served another go.mod file")
)

var internalDomains = []string{"corp", "home", "internal", "intranet", "lan", "local", "localdomain", "localhost", "private"}

// Client asks the public module proxy and the checksum database. It refuses
// to send the name of a module that may be private.
type Client struct {
	http      *http.Client
	proxy     string
	checksums *checksumDatabase
	private   string
	files     *memory[module.Version]
	maxGraph  int
}

// Options configure a Client. Private holds patterns as in GOPRIVATE, and
// every key in Keys must have signed what the checksum database says. Without
// LogHeads its newest state is forgotten at exit. Logger gets the proof when
// the checksum database contradicts itself.
type Options struct {
	HTTP             *http.Client
	Proxy            string
	ChecksumDatabase string
	Keys             []string
	Private          []string
	LogHeads         LogHeads
	Logger           *slog.Logger
}

// NewClient returns a Client.
func NewClient(options Options) *Client {
	client := &Client{http: options.HTTP, proxy: options.Proxy, files: newMemory[module.Version](maxRememberedBytes), maxGraph: maxModulesInGraph}
	client.private = strings.ToLower(strings.Join(options.Private, ","))
	client.checksums = newChecksumDatabase(client.fetch, options.ChecksumDatabase, options.Keys, options.LogHeads, options.Logger)
	return client
}

// MayBePrivate reports whether a module path matches a configured pattern or
// names a host that the public internet does not have.
func (c *Client) MayBePrivate(path string) bool {
	path = strings.ToLower(path)
	host, _, _ := strings.Cut(path, "/")
	labels := strings.Split(host, ".")
	_, notAddress := netip.ParseAddr(host)
	return len(labels) == 1 || notAddress == nil || slices.Contains(internalDomains, labels[len(labels)-1]) || module.MatchPrefixPatterns(c.private, path)
}

// moduleFile returns the go.mod file of a version that has the hash want. An
// answer of the proxy is remembered only if it has that hash, and what is
// remembered is compared again on every use, because want can come from a
// pull request.
func (c *Client) moduleFile(ctx context.Context, version module.Version, want string) ([]byte, error) {
	if known, found := c.files.get(version); found && hasHash(known, want) {
		return known, nil
	}
	content, err := c.ask(ctx, version.Path, "/@v/", version.Version, ".mod", maxModuleFileBytes)
	if err != nil {
		return nil, err
	}
	if !hasHash(content, want) {
		return nil, fmt.Errorf("%w of %s", errOtherModuleFile, version)
	}
	c.files.put(version, content)
	return content, nil
}

// publishedModuleFile returns the go.mod file of a version that no go.sum
// names, compared with the checksum database. A version the database does not
// have cannot be compared, which says nothing about the update that asks.
func (c *Client) publishedModuleFile(ctx context.Context, version module.Version) ([]byte, error) {
	hashes, err := c.Hashes(ctx, version)
	if errors.Is(err, ErrMissing) {
		return nil, fmt.Errorf("the checksum database does not have %s, so its go.mod file cannot be compared", version)
	}
	if err != nil {
		return nil, err
	}
	content, err := c.moduleFile(ctx, version, hashes.ModuleFile)
	if errors.Is(err, errOtherModuleFile) {
		return nil, fmt.Errorf("the proxy's go.mod file of %s is not the one in the checksum database", version)
	}
	return content, err
}

// ClaimedTime returns the date of a version. Its publisher can choose it.
func (c *Client) ClaimedTime(ctx context.Context, version module.Version) (time.Time, error) {
	info, err := c.info(ctx, version.Path, "/@v/", version.Version, ".info")
	if err != nil {
		return time.Time{}, err
	}
	if info.Version != version.Version {
		return time.Time{}, fmt.Errorf("the proxy described %s instead of %s", info.Version, version)
	}
	return info.Time, nil
}

// Name returns the path that a version gives itself in its go.mod file. It is
// another one than that of the module if the module was renamed, and the go
// command then refuses the version. The file must be the one in the checksum
// database.
func (c *Client) Name(ctx context.Context, version module.Version) (string, error) {
	content, err := c.publishedModuleFile(ctx, version)
	if err != nil {
		return "", err
	}
	return modfile.ModulePath(content), nil
}

// Versions lists the tagged versions of a module.
func (c *Client) Versions(ctx context.Context, path string) ([]string, error) {
	content, err := c.ask(ctx, path, "/@v/list", "", "", maxResponseBytes)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(strings.Fields(string(content)), func(version string) bool { return !semver.IsValid(version) }), nil
}

// Retraction returns why the author of a module withdrew a version, according
// to the go.mod file of the version the go command takes as the latest. It is
// empty if the version was not withdrawn. Every go.mod file it reads must be
// the one in the checksum database, so the proxy cannot hide a retraction by
// serving another file.
func (c *Client) Retraction(ctx context.Context, version module.Version, versions []string) (string, error) {
	latest, err := c.latest(ctx, version.Path, versions)
	if err != nil {
		return "", err
	}
	content, err := c.publishedModuleFile(ctx, latest)
	if err != nil {
		return "", err
	}
	file, err := modfile.ParseLax(moduleFileName, content, nil)
	if err != nil {
		return "", fmt.Errorf("read go.mod of %s: %w", latest, err)
	}
	for _, retract := range file.Retract {
		if semver.Compare(retract.Low, version.Version) <= 0 && semver.Compare(version.Version, retract.High) <= 0 {
			return strings.TrimSpace("retracted by its author: " + retract.Rationale), nil
		}
	}
	return "", nil
}

// latest chooses as the go command does: if the newest version without
// +incompatible has a go.mod file, the +incompatible ones do not count, and a
// release goes before any pre-release.
func (c *Client) latest(ctx context.Context, path string, versions []string) (module.Version, error) {
	isIncompatible := func(version string) bool { return strings.HasSuffix(version, incompatibleSuffix) }
	compatible := slices.DeleteFunc(slices.Clone(versions), isIncompatible)
	if len(compatible) > 0 && len(compatible) < len(versions) {
		content, err := c.publishedModuleFile(ctx, module.Version{Path: path, Version: slices.MaxFunc(compatible, semver.Compare)})
		if err != nil {
			return module.Version{}, err
		}
		if string(content) != "module "+modfile.AutoQuote(path)+"\n" {
			versions = compatible
		}
	}
	releases := slices.DeleteFunc(slices.Clone(versions), func(version string) bool { return semver.Prerelease(version) != "" })
	if len(releases) > 0 {
		versions = releases
	}
	if len(versions) > 0 {
		return module.Version{Path: path, Version: slices.MaxFunc(versions, semver.Compare)}, nil
	}
	info, err := c.info(ctx, path, "/@latest", "", "")
	return module.Version{Path: path, Version: info.Version}, err
}

type versionInfo struct {
	Version string
	Time    time.Time
}

func (c *Client) info(ctx context.Context, path, endpoint, version, suffix string) (versionInfo, error) {
	var info versionInfo
	content, err := c.ask(ctx, path, endpoint, version, suffix, maxResponseBytes)
	if err != nil {
		return info, err
	}
	if err := json.Unmarshal(content, &info); err != nil {
		return info, fmt.Errorf("malformed answer about %s: %w", path, err)
	}
	return info, nil
}

func (c *Client) ask(ctx context.Context, path, endpoint, version, suffix string, limit int) ([]byte, error) {
	if c.MayBePrivate(path) {
		return nil, fmt.Errorf("%w: %s", ErrPrivate, path)
	}
	escapedPath, err := module.EscapePath(path)
	if err != nil {
		return nil, err
	}
	if version != "" {
		if version, err = module.EscapeVersion(version); err != nil {
			return nil, err
		}
	}
	return c.fetch(ctx, c.proxy+"/"+escapedPath+endpoint+version+suffix, limit)
}

func (c *Client) fetch(ctx context.Context, address string, limit int) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", userAgent)
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusGone:
		return nil, fmt.Errorf("%w: %s answered %d", ErrMissing, address, response.StatusCode)
	default:
		return nil, fmt.Errorf("%s answered %d", address, response.StatusCode)
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err == nil && len(content) > limit {
		err = fmt.Errorf("%w: %s", errTooLarge, address)
	}
	return content, err
}
