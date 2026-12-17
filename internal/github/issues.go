package github

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Issue is an issue peephole created or found.
type Issue struct {
	Number int
	URL    string
}

type issueBody struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

type issueResponse struct {
	Number      int       `json:"number"`
	URL         string    `json:"html_url"`
	Title       string    `json:"title"`
	Body        string    `json:"body"`
	PullRequest *struct{} `json:"pull_request"`
}

// CreateIssue opens an issue. It needs the issues permission with write access.
func (c *Client) CreateIssue(ctx context.Context, repository, title, body string) (Issue, error) {
	var created issueResponse
	address := c.endpoint(nil, repositoryEndpoint(repository, "issues")...)
	if err := c.write(ctx, repository, http.MethodPost, address, issueBody{Title: title, Body: body}, &created); err != nil {
		return Issue{}, fmt.Errorf("create issue: %w", err)
	}
	if created.Number == 0 || created.URL == "" {
		return Issue{}, fmt.Errorf("create issue: %w", ErrIncomplete)
	}
	return Issue{Number: created.Number, URL: created.URL}, nil
}

// FindIssue looks through the issues updated since the given time, open or
// closed, newest first, for one with exactly this title whose body starts
// with marker. Pull requests are not issues here.
func (c *Client) FindIssue(ctx context.Context, repository, title, marker string, since time.Time) (Issue, bool, error) {
	query := url.Values{
		"state": {"all"}, "sort": {"created"}, "direction": {"desc"},
		"since": {since.UTC().Format(time.RFC3339)}, "per_page": {strconv.Itoa(pageSize)},
	}
	address := c.endpoint(query, repositoryEndpoint(repository, "issues")...)
	var found Issue
	var matched bool
	err := eachPage(ctx, c, repository, address, func(page []issueResponse) bool {
		for _, candidate := range page {
			if candidate.PullRequest == nil && candidate.Title == title && strings.HasPrefix(candidate.Body, marker) {
				found, matched = Issue{Number: candidate.Number, URL: candidate.URL}, true
				return true
			}
		}
		return false
	})
	if err != nil {
		return Issue{}, false, fmt.Errorf("find issue: %w", err)
	}
	return found, matched, nil
}
