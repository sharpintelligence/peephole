package github

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	maxTagDepth  = 3
	tagReference = "refs/tags/"
)

// Release is a published GitHub release. PublishedAt comes from GitHub's clock.
type Release struct {
	Tag         string     `json:"tag_name"`
	Draft       bool       `json:"draft"`
	Prerelease  bool       `json:"prerelease"`
	Immutable   bool       `json:"immutable"`
	PublishedAt *time.Time `json:"published_at"`
	UpdatedAt   *time.Time `json:"updated_at"`
	URL         string     `json:"html_url"`
	Body        string     `json:"body"`
}

// Releases returns the newest releases of an upstream repository, at most one page.
func (c *Client) Releases(ctx context.Context, credentialRepository, upstream string) ([]Release, error) {
	var releases []Release
	if _, err := c.get(ctx, credentialRepository, c.endpoint(paged(nil), repositoryEndpoint(upstream, "releases")...), &releases); err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	return releases, nil
}

// Release returns the release for a tag.
func (c *Client) Release(ctx context.Context, credentialRepository, upstream, tag string) (Release, error) {
	var release Release
	if _, err := c.get(ctx, credentialRepository, c.endpoint(nil, repositoryEndpoint(upstream, "releases", "tags", tag)...), &release); err != nil {
		return Release{}, fmt.Errorf("read release: %w", err)
	}
	return release, nil
}

// TagCommit returns the commit a tag points at.
func (c *Client) TagCommit(ctx context.Context, credentialRepository, upstream, tag string) (string, error) {
	type target struct {
		Object struct {
			SHA  string `json:"sha"`
			Type string `json:"type"`
		} `json:"object"`
	}
	var found target
	address := c.endpoint(url.Values{}, repositoryEndpoint(upstream, "git", "ref", "tags", tag)...)
	for range maxTagDepth {
		if _, err := c.get(ctx, credentialRepository, address, &found); err != nil {
			return "", fmt.Errorf("read tag: %w", err)
		}
		if found.Object.Type == "commit" {
			return found.Object.SHA, nil
		}
		address = c.endpoint(nil, repositoryEndpoint(upstream, "git", "tags", found.Object.SHA)...)
	}
	return "", fmt.Errorf("read tag: %w", ErrIncomplete)
}

// Tags lists the tags of an upstream repository that start with prefix.
func (c *Client) Tags(ctx context.Context, credentialRepository, upstream, prefix string) ([]string, error) {
	type reference struct {
		Ref string `json:"ref"`
	}
	var tags []string
	address := c.endpoint(paged(nil), repositoryEndpoint(upstream, "git", "matching-refs", "tags", prefix)...)
	err := eachPage(ctx, c, credentialRepository, address, func(page []reference) bool {
		for _, found := range page {
			tags = append(tags, strings.TrimPrefix(found.Ref, tagReference))
		}
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("list tags: %w", err)
	}
	return tags, nil
}
