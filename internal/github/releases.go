package github

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const tagReference = "refs/tags/"

// Release is a published GitHub release. PublishedAt comes from GitHub's clock.
type Release struct {
	Tag         string     `json:"tag_name"`
	Draft       bool       `json:"draft"`
	Prerelease  bool       `json:"prerelease"`
	Immutable   bool       `json:"immutable"`
	PublishedAt *time.Time `json:"published_at"`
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
