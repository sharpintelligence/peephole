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

// Issue is an issue peephole created or found. Body is only filled in by
// FindOpenIssue.
type Issue struct {
	Number int
	URL    string
	Body   string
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

// UpdateIssue replaces the title and body of an issue. It needs the issues
// permission with write access.
func (c *Client) UpdateIssue(ctx context.Context, repository string, number int, title, body string) (Issue, error) {
	var updated issueResponse
	address := c.endpoint(nil, repositoryEndpoint(repository, "issues", strconv.Itoa(number))...)
	if err := c.write(ctx, repository, http.MethodPatch, address, issueBody{Title: title, Body: body}, &updated); err != nil {
		return Issue{}, fmt.Errorf("update issue: %w", err)
	}
	if updated.Number == 0 || updated.URL == "" {
		return Issue{}, fmt.Errorf("update issue: %w", ErrIncomplete)
	}
	return Issue{Number: updated.Number, URL: updated.URL}, nil
}

// FindOpenIssue looks through the open issues, oldest first, for one with
// exactly this title whose body starts with prefix, and returns it with its
// body. Pull requests are not issues here.
func (c *Client) FindOpenIssue(ctx context.Context, repository, title, prefix string) (Issue, bool, error) {
	query := url.Values{
		"state": {"open"}, "sort": {"created"}, "direction": {"asc"}, "per_page": {strconv.Itoa(pageSize)},
	}
	address := c.endpoint(query, repositoryEndpoint(repository, "issues")...)
	var found Issue
	var matched bool
	err := eachPage(ctx, c, repository, address, func(page []issueResponse) bool {
		for _, candidate := range page {
			if candidate.PullRequest == nil && candidate.Title == title && strings.HasPrefix(candidate.Body, prefix) {
				found, matched = Issue{Number: candidate.Number, URL: candidate.URL, Body: candidate.Body}, true
				return true
			}
		}
		return false
	})
	if err != nil {
		return Issue{}, false, fmt.Errorf("find open issue: %w", err)
	}
	return found, matched, nil
}
