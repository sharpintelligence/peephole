package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	tagsPath     = "/tags/list"
	tagsPerPage  = "1000"
	jsonFormat   = "application/json"
	nextPageLink = "Link"

	// The largest list known when this was written has 48,000 tags, and some registries put 100 on a page.
	maxTagPages  = 400
	maxTags      = 100_000
	maxListBytes = 16 << 20
	maxNewer     = 500

	// A list may take this long, and no more than this part of the time that is left for the pull request.
	listTime  = time.Minute
	listShare = 4

	// One list serves every tag of an image in a pull request.
	listShared   = 5 * time.Minute
	maxKeptBytes = 64 << 20

	isMirror     = "the registry is a mirror, which lists only a part of what it serves"
	isPartial    = "the list lacks the tag that the registry has just served"
	isTooSlow    = "the list took too long"
	isTooLong    = "the list is too long"
	isUnusable   = "the registry gave no usable list"
	isTooMany    = "the list has too many newer releases"
	isNotGiving  = "the registry does not give a list"
	isNotServed  = "the list names a tag that the registry does not serve"
	isUncompared = "the registry does not let the content of two of its tags be compared"
)

// mirrors are public pull-through caches. They list what they have fetched so far.
var mirrors = []string{"mirror.gcr.io", "docker.m.daocloud.io"}

var nextPage = regexp.MustCompile(`<([^>]+)>;\s*rel="?next"?`)

// unlistedError says in words for people why there is no list.
type unlistedError struct {
	why   string
	cause error
}

func (e *unlistedError) Error() string {
	return fmt.Sprintf("list the tags: %s: %v", e.why, e.cause)
}

func (e *unlistedError) Unwrap() error {
	return e.cause
}

// tagList is a list as it was at a time, or why there is none. Uploaded is
// when the registry received the content of a tag, for registries that say so.
type tagList struct {
	tags     []string
	uploaded map[string]time.Time
	err      error
	at       time.Time
	bytes    int
}

// addNewer lists the tags of the image and keeps the higher releases in the
// line of a version that the registry has just served, and those that went on
// with other numbers in the suffix. Without a complete list
// the release says why. It only fails if the time for everything has ended, or
// for the operator's log, and the release can be used even then.
func (m *manifestReader) addNewer(ctx context.Context, update facts.Update, maxAge time.Duration, release *facts.Release) error {
	current := update.NewVersion
	if !version.HasLine(current) {
		return nil
	}
	if slices.Contains(mirrors, m.image.registry) {
		release.TagsUnlisted = isMirror
		return nil
	}
	list, err := m.list(ctx, maxAge)
	if err != nil {
		return err
	}
	release.TagsListedAt = list.at
	var failure *unlistedError
	switch {
	case errors.Is(list.err, errUnsupported), errors.Is(list.err, errMissing):
		release.TagsUnlisted = isNotGiving
		return nil
	case errors.As(list.err, &failure):
		release.TagsUnlisted, release.ListFailure = failure.why, failure.Error()
		return failure
	}
	keepNewer(current, list.tags, release)
	if !m.resolver.moves(update) {
		if err := m.tellApart(ctx, current, list.tags, release); err != nil {
			return err
		}
	}
	keepOtherSuffixes(current, list.tags, release)
	if !datesUploads(m.image.registry) {
		return nil
	}
	for index, newer := range release.Newer {
		if at, found := list.uploaded[newer.Version]; found {
			release.Newer[index].UploadedAt = &at
		}
	}
	return nil
}

// datesUploads reports whether the registry is one of Google's, whose list
// says by its own clock when it received each content. Any other registry can
// send the same field with times its operator chose.
func datesUploads(registry string) bool {
	return registry == "gcr.io" || registry == "registry.k8s.io" || strings.HasSuffix(registry, ".gcr.io") || strings.HasSuffix(registry, "-docker.pkg.dev")
}

// keepNewer keeps what is newer than a version that the registry has just
// served, if the list is complete.
func keepNewer(current string, listed []string, release *facts.Release) {
	names := version.NewerInLine(current, listed)
	switch {
	case !slices.Contains(listed, current):
		release.TagsUnlisted = isPartial
		return
	case len(names) > maxNewer:
		release.TagsUnlisted = isTooMany
		return
	}
	release.TagsListed, release.LineTags = true, version.InLine(current, listed)
	for _, name := range names {
		release.Newer = append(release.Newer, facts.NewerTag{Version: name})
	}
}

// keepOtherSuffixes adds the higher releases and the later builds whose suffix
// has other numbers, behind those of the line, and their lines. A tag of two
// numbers with a longer release has none, whether it moves with that or is
// apart from it, and neither has one that ends another tag behind a version. A
// tag of two numbers that the list shows to move in one of these ways is none.
func keepOtherSuffixes(current string, listed []string, release *facts.Release) {
	if !release.TagsListed {
		return
	}
	names := version.NewerWithOtherSuffixNumbers(current, listed)
	if len(release.Newer)+len(names) > maxNewer {
		unlist(release, isTooMany)
		return
	}
	release.LineTags = append(release.LineTags, version.InLines(names, listed)...)
	for _, name := range names {
		release.Newer = append(release.Newer, facts.NewerTag{Version: name, OtherSuffix: true})
	}
}

// tellApart settles what the list cannot: whether a tag of two numbers moves
// with the highest tag that has one number more or, if there is none, with the
// highest that has two numbers more or more. It does if both serve the same
// content. Otherwise the higher releases of the line are newer, and so are the
// tags in the line of the compared tag. A list that names a tag the registry
// does not serve is not complete, and content that cannot be compared says nothing.
func (m *manifestReader) tellApart(ctx context.Context, current string, listed []string, release *facts.Release) error {
	longer := version.LongerRelease(current, listed)
	if !release.TagsListed || longer == "" {
		return nil
	}
	header, _, err := m.read(ctx, http.MethodHead, longer)
	if errors.Is(err, errMissing) {
		unlist(release, isNotServed)
		return nil
	}
	same := false
	if err == nil {
		same, err = m.sameContent(ctx, release.ServedDigest, header.Get(digestHeader))
	}
	names := version.NewerBeside(current, listed)
	switch {
	case errors.Is(err, errMissing), errors.Is(err, errUnsupported):
		unlist(release, isUncompared)
	case err != nil:
		return err
	case same:
	case len(names) > maxNewer:
		unlist(release, isTooMany)
	default:
		release.ApartFrom = longer
		release.LineTags = append(release.LineTags, version.InLine(longer, listed)...)
		for _, name := range names {
			release.Newer = append(release.Newer, facts.NewerTag{Version: name})
		}
	}
	return nil
}

func unlist(release *facts.Release, why string) {
	release.TagsListed, release.TagsUnlisted, release.LineTags, release.Newer = false, why, nil, nil
}

// list returns the list of the image, from an answer no older than maxAge. It
// fails only if the time for everything has ended.
func (m *manifestReader) list(ctx context.Context, maxAge time.Duration) (tagList, error) {
	resolver := m.resolver
	now := resolver.now()
	resolver.mutex.Lock()
	known, found := resolver.lists[m.image]
	resolver.mutex.Unlock()
	if found && now.Sub(known.at) < maxAge {
		return known, nil
	}
	limited, cancel := context.WithTimeout(ctx, timeForList(ctx))
	defer cancel()
	asked := tagList{at: now}
	asked.tags, asked.uploaded, asked.err = m.tags(limited)
	var failure *unlistedError
	switch {
	case ctx.Err() != nil:
		return tagList{}, ctx.Err()
	case asked.err == nil, errors.Is(asked.err, errUnsupported), errors.Is(asked.err, errMissing), errors.As(asked.err, &failure):
	case limited.Err() != nil:
		asked.err = &unlistedError{isTooSlow, limited.Err()}
	default:
		asked.err = &unlistedError{isUnusable, asked.err}
	}
	for _, tag := range asked.tags {
		asked.bytes += len(tag)
	}
	for tag := range asked.uploaded {
		asked.bytes += len(tag)
	}
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	kept := asked.bytes
	for image, other := range resolver.lists {
		if now.Sub(other.at) >= listShared || image == m.image {
			delete(resolver.lists, image)
			continue
		}
		kept += other.bytes
	}
	if kept > maxKeptBytes || len(resolver.lists) >= maxCachedReleases {
		clear(resolver.lists)
	}
	resolver.lists[m.image] = asked
	return asked, nil
}

func timeForList(ctx context.Context) time.Duration {
	end, limited := ctx.Deadline()
	if !limited {
		return listTime
	}
	return min(listTime, time.Until(end)/listShare)
}

func (m *manifestReader) tags(ctx context.Context) ([]string, map[string]time.Time, error) {
	query := url.Values{"n": {tagsPerPage}}.Encode()
	var found []string
	uploads := uploadTimes{}
	left := maxListBytes
	for range maxTagPages {
		header, body, err := m.ask(ctx, http.MethodGet, tagsPath+"?"+query, jsonFormat, left)
		if errors.Is(err, errTooLarge) {
			return nil, nil, &unlistedError{isTooLong, err}
		}
		if err != nil {
			return nil, nil, err
		}
		left -= len(body)
		var page struct {
			Tags     *[]string         `json:"tags"`
			Manifest json.RawMessage   `json:"manifest"`
			Errors   []json.RawMessage `json:"errors"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, nil, fmt.Errorf("malformed list: %w", err)
		}
		if page.Tags == nil || len(page.Errors) > 0 {
			return nil, nil, errors.New("the answer has errors or no list")
		}
		if found = append(found, *page.Tags...); len(found) > maxTags {
			return nil, nil, &unlistedError{isTooLong, fmt.Errorf("more than %d tags", maxTags)}
		}
		uploads.read(page.Manifest)
		next := nextPage.FindStringSubmatch(header.Get(nextPageLink))
		if next == nil {
			return found, uploads.known(), nil
		}
		address, err := url.Parse(next[1])
		if err != nil {
			return nil, nil, fmt.Errorf("the next page has no address: %w", err)
		}
		query = address.RawQuery
	}
	return nil, nil, &unlistedError{isTooLong, fmt.Errorf("more than %d pages", maxTagPages)}
}

// uploadedEntry is what Google's registries add to a list about one content:
// its tags and when the registry received it, by the registry's own clock.
type uploadedEntry struct {
	Tags     []string `json:"tag"`
	Uploaded string   `json:"timeUploadedMs"`
}

// uploadTimes are the contents of the tags and when they were received. A
// tag that two contents claim, or whose time cannot be read, has no time.
type uploadTimes map[string]upload

type upload struct {
	content string
	at      *time.Time
}

// read takes the times from a page. A list without them, or with them in
// another form, dates nothing. A page may name a content again.
func (u uploadTimes) read(manifest json.RawMessage) {
	var entries map[string]uploadedEntry
	if json.Unmarshal(manifest, &entries) != nil {
		return
	}
	for content, entry := range entries {
		milliseconds, err := strconv.ParseInt(entry.Uploaded, 10, 64)
		received := upload{content: content}
		if err == nil && milliseconds > 0 {
			moment := time.UnixMilli(milliseconds).UTC()
			received.at = &moment
		}
		for _, tag := range entry.Tags {
			if known, claimed := u[tag]; claimed && known.content != content {
				u[tag] = upload{}
				continue
			}
			u[tag] = received
		}
	}
}

func (u uploadTimes) known() map[string]time.Time {
	found := map[string]time.Time{}
	for tag, received := range u {
		if received.at != nil {
			found[tag] = *received.at
		}
	}
	return found
}
