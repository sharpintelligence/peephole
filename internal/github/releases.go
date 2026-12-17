package github

import (
	"context"
	"fmt"
	"time"
)

// Release is a published GitHub release. PublishedAt comes from GitHub's clock.
type Release struct {
	Tag         string     `json:"tag_name"`
	Draft       bool       `json:"draft"`
	Prerelease  bool       `json:"prerelease"`
	Immutable   bool       `json:"immutable"`
	PublishedAt *time.Time `json:"published_at"`
}

// Release returns the release for a tag.
func (c *Client) Release(ctx context.Context, credentialRepository, upstream, tag string) (Release, error) {
	var release Release
	if _, err := c.get(ctx, credentialRepository, c.endpoint(nil, repositoryEndpoint(upstream, "releases", "tags", tag)...), &release); err != nil {
		return Release{}, fmt.Errorf("read release: %w", err)
	}
	return release, nil
}
