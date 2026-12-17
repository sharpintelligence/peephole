package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	tagsPath     = "/tags/list"
	tagsPerPage  = "1000"
	maxTagPages  = 200
	jsonFormat   = "application/json"
	nextPageLink = "Link"
)

var nextPage = regexp.MustCompile(`<([^>]+)>;\s*rel="?next"?`)

// addNewer lists the tags of the image and keeps the higher releases in the
// line of a version. A registry that never lists them is no failure: then the
// release says that there is no list.
func (m *manifestReader) addNewer(ctx context.Context, current string, release *facts.Release) error {
	if !version.HasLine(current) {
		return nil
	}
	names, err := m.newer(ctx, current)
	if errors.Is(err, errUnsupported) || errors.Is(err, errMissing) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errUnlisted, err)
	}
	release.TagsListed = true
	for _, name := range names {
		release.Newer = append(release.Newer, facts.NewerTag{Version: name})
	}
	return nil
}

func (m *manifestReader) newer(ctx context.Context, current string) ([]string, error) {
	query := url.Values{"n": {tagsPerPage}}.Encode()
	var found []string
	for range maxTagPages {
		header, body, err := m.ask(ctx, http.MethodGet, tagsPath+"?"+query, jsonFormat)
		if err != nil {
			return nil, err
		}
		var page struct {
			Tags []string `json:"tags"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("malformed list: %w", err)
		}
		found = append(found, version.NewerInLine(current, page.Tags)...)
		next := nextPage.FindStringSubmatch(header.Get(nextPageLink))
		if next == nil {
			return version.NewerInLine(current, found), nil
		}
		address, err := url.Parse(next[1])
		if err != nil {
			return nil, fmt.Errorf("%w: the next page has no address", errUnsupported)
		}
		query = address.RawQuery
	}
	return nil, fmt.Errorf("%w: more than %d pages of tags", errUnsupported, maxTagPages)
}
