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

	isMirror    = "the registry is a mirror, which lists only a part of what it serves"
	isPartial   = "the list lacks the tag that the registry has just served"
	isTooSlow   = "the list took too long"
	isTooLong   = "the list is too long"
	isUnusable  = "the registry gave no usable list"
	isTooMany   = "the list has too many newer releases"
	isNotGiving = "the registry does not give a list"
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

// tagList is a list as it was at a time, or why there is none.
type tagList struct {
	tags  []string
	err   error
	at    time.Time
	bytes int
}

// addNewer lists the tags of the image and keeps the higher releases in the
// line of a version that the registry has just served. Without a complete list
// the release says why. It only fails if the time for everything has ended, or
// for the operator's log, and the release can be used even then.
func (m *manifestReader) addNewer(ctx context.Context, current string, maxAge time.Duration, release *facts.Release) error {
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
		release.TagsUnlisted = failure.why
		return failure
	}
	keepNewer(current, list.tags, release)
	return nil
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
	asked.tags, asked.err = m.tags(limited)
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

func (m *manifestReader) tags(ctx context.Context) ([]string, error) {
	query := url.Values{"n": {tagsPerPage}}.Encode()
	var found []string
	left := maxListBytes
	for range maxTagPages {
		header, body, err := m.ask(ctx, http.MethodGet, tagsPath+"?"+query, jsonFormat, left)
		if errors.Is(err, errTooLarge) {
			return nil, &unlistedError{isTooLong, err}
		}
		if err != nil {
			return nil, err
		}
		left -= len(body)
		var page struct {
			Tags   *[]string         `json:"tags"`
			Errors []json.RawMessage `json:"errors"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("malformed list: %w", err)
		}
		if page.Tags == nil || len(page.Errors) > 0 {
			return nil, errors.New("the answer has errors or no list")
		}
		if found = append(found, *page.Tags...); len(found) > maxTags {
			return nil, &unlistedError{isTooLong, fmt.Errorf("more than %d tags", maxTags)}
		}
		next := nextPage.FindStringSubmatch(header.Get(nextPageLink))
		if next == nil {
			return found, nil
		}
		address, err := url.Parse(next[1])
		if err != nil {
			return nil, fmt.Errorf("the next page has no address: %w", err)
		}
		query = address.RawQuery
	}
	return nil, &unlistedError{isTooLong, fmt.Errorf("more than %d pages", maxTagPages)}
}
