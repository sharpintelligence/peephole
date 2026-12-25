// Package pypi asks pypi.org what it published for a version of a package:
// its files with their hashes, sizes and upload times, whether it was yanked,
// its known vulnerabilities, and which versions of the package exist. The
// host is fixed. Nothing is downloaded but these answers.
package pypi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/uvlock"
	"github.com/sharpintelligence/peephole/internal/version"
)

// Host is the only index that is asked.
const Host = "pypi.org"

const (
	index            = "https://" + Host
	userAgent        = "peephole (+https://github.com/sharpintelligence/peephole)"
	indexFormat      = "application/vnd.pypi.simple.v1+json"
	maxResponseBytes = 32 << 20
	sourceArchive    = "sdist"
	wheel            = "bdist_wheel"
	postRelease      = ".post"
	shownFraction    = 3
)

var (
	// ErrMissing means that pypi.org says it does not have the package or the version.
	ErrMissing = errors.New("pypi.org does not have it")
	// ErrAnother means that pypi.org answered about another package or version than it was asked for.
	ErrAnother = errors.New("pypi.org answered about something else")

	uploadTime = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z$`)
	sha256Hex  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$`)
	number     = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,17})$`)
)

// Client asks pypi.org. The zero value is not usable; see NewClient.
type Client struct {
	http *http.Client
}

// NewClient returns a client that sends its requests through the given one.
func NewClient(client *http.Client) *Client {
	return &Client{http: client}
}

// File is a file of a release as pypi.org states it. The embedded File has
// the upload time as a lock file writes it, and UploadedAt is the same moment
// in full.
type File struct {
	uvlock.File
	UploadedAt time.Time
	Yanked     bool
}

// Release is what pypi.org states about one version of a package. Files has
// only the wheels and source archives that could be read in full, so a file
// that is not among them is not known to be published. Vulnerabilities are
// the identifiers of the known ones that were not withdrawn; if the list was
// missing or unreadable, VulnerabilitiesUnknown says why and they mean nothing.
type Release struct {
	Files                  []File
	Yanked                 bool
	Vulnerabilities        []string
	VulnerabilitiesUnknown string
}

// FirstUploaded returns when the first file of the release was uploaded, and
// false for a release without a file.
func (r Release) FirstUploaded() (time.Time, bool) {
	var first time.Time
	for _, file := range r.Files {
		if first.IsZero() || file.UploadedAt.Before(first) {
			first = file.UploadedAt
		}
	}
	return first, !first.IsZero()
}

// PageOf returns the address that is asked about a version of a package.
func PageOf(name, release string) string {
	return index + "/pypi/" + url.PathEscape(name) + "/" + url.PathEscape(release) + "/json"
}

type releaseAnswer struct {
	Info struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Yanked  bool   `json:"yanked"`
	} `json:"info"`
	Files []struct {
		URL     string `json:"url"`
		Kind    string `json:"packagetype"`
		Size    int64  `json:"size"`
		Time    string `json:"upload_time_iso_8601"`
		Yanked  bool   `json:"yanked"`
		Digests struct {
			SHA256 string `json:"sha256"`
		} `json:"digests"`
	} `json:"urls"`
	Vulnerabilities *[]struct {
		ID        string  `json:"id"`
		Withdrawn *string `json:"withdrawn"`
	} `json:"vulnerabilities"`
}

// Release asks about one version of a package. The answer must name exactly
// that package and that version, written the same way.
func (c *Client) Release(ctx context.Context, name, release string) (Release, error) {
	var answer releaseAnswer
	if err := c.fetch(ctx, PageOf(name, release), "", &answer); err != nil {
		return Release{}, err
	}
	if !facts.PyPI.SamePackage(answer.Info.Name, name) || answer.Info.Version != release {
		return Release{}, fmt.Errorf("%w: %s %s was asked for", ErrAnother, name, release)
	}
	found := Release{Yanked: answer.Info.Yanked}
	for _, stated := range answer.Files {
		cut, uploaded, readable := readTime(stated.Time)
		if !readable || !sha256Hex.MatchString(stated.Digests.SHA256) || stated.Size < 0 || stated.Kind != wheel && stated.Kind != sourceArchive {
			continue
		}
		found.Files = append(found.Files, File{
			File:       uvlock.File{URL: stated.URL, SHA256: stated.Digests.SHA256, Size: stated.Size, UploadTime: cut, Wheel: stated.Kind == wheel},
			UploadedAt: uploaded, Yanked: stated.Yanked,
		})
	}
	if answer.Vulnerabilities == nil {
		found.VulnerabilitiesUnknown = "pypi.org gave no list of known vulnerabilities"
		return found, nil
	}
	for _, known := range *answer.Vulnerabilities {
		switch {
		case !identifier.MatchString(known.ID):
			found.Vulnerabilities, found.VulnerabilitiesUnknown = nil, "pypi.org's list of known vulnerabilities has an entry without a readable name"
			return found, nil
		case (known.Withdrawn == nil || *known.Withdrawn == "") && !slices.Contains(found.Vulnerabilities, known.ID):
			found.Vulnerabilities = append(found.Vulnerabilities, known.ID)
		}
	}
	return found, nil
}

// readTime reads an upload time and cuts it to the milliseconds a lock file
// has, without zeros at the end.
func readTime(stated string) (cut string, uploaded time.Time, readable bool) {
	match := uploadTime.FindStringSubmatch(stated)
	if match == nil {
		return "", time.Time{}, false
	}
	uploaded, err := time.Parse(time.RFC3339Nano, stated)
	if err != nil {
		return "", time.Time{}, false
	}
	cut = match[1]
	if fraction := strings.TrimRight(match[2][:min(len(match[2]), shownFraction)], "0"); fraction != "" {
		cut += "." + fraction
	}
	return cut + "Z", uploaded, true
}

// Versions lists the versions pypi.org has of a package, as it writes them.
func (c *Client) Versions(ctx context.Context, name string) ([]string, error) {
	var answer struct {
		Versions *[]string `json:"versions"`
	}
	if err := c.fetch(ctx, index+"/simple/"+url.PathEscape(name)+"/", indexFormat, &answer); err != nil {
		return nil, err
	}
	if answer.Versions == nil {
		return nil, errors.New("pypi.org gave no list of versions")
	}
	return *answer.Versions, nil
}

// Followers returns the versions of a list that can replace a broken release:
// its post-releases, written as the release, ".post" and a number, and then
// the higher versions of plain numbers that share its first two numbers. Each
// group is in rising order. Every other way to write a version is left out.
func Followers(release string, versions []string) []string {
	base, _ := version.Parse(release)
	var posts, plain []string
	for _, other := range versions {
		rest, isPost := strings.CutPrefix(other, release+postRelease)
		parsed, _ := version.Parse(other)
		switch {
		case slices.Contains(posts, other) || slices.Contains(plain, other):
		case isPost && number.MatchString(rest):
			posts = append(posts, other)
		case uvlock.PlainVersion(other) && parsed.SameMinor(base) && parsed.Compare(base) > 0:
			plain = append(plain, other)
		}
	}
	order := func(first, second string) int {
		one, _ := version.Parse(first)
		other, _ := version.Parse(second)
		return one.Compare(other)
	}
	slices.SortFunc(posts, func(first, second string) int {
		return order(strings.TrimPrefix(first, release+postRelease), strings.TrimPrefix(second, release+postRelease))
	})
	slices.SortStableFunc(plain, order)
	return append(posts, plain...)
}

func (c *Client) fetch(ctx context.Context, address, accept string, out any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", userAgent)
	if accept != "" {
		request.Header.Set("Accept", accept)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusGone:
		return fmt.Errorf("%w: %s", ErrMissing, address)
	default:
		return fmt.Errorf("%s answered %d", address, response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxResponseBytes {
		return fmt.Errorf("the answer of %s is larger than %d bytes", address, maxResponseBytes)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("malformed answer from %s: %w", address, err)
	}
	return nil
}
