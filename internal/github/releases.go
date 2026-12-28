package github

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const tagReference = "refs/tags/"

// Release is a published GitHub release. PublishedAt comes from GitHub's clock.
// UpdatedAt moves when its text is edited, and for other reasons as well.
type Release struct {
	Tag         string     `json:"tag_name"`
	Draft       bool       `json:"draft"`
	Prerelease  bool       `json:"prerelease"`
	Immutable   bool       `json:"immutable"`
	PublishedAt *time.Time `json:"published_at"`
	UpdatedAt   *time.Time `json:"updated_at"`
	URL         string     `json:"html_url"`
	Body        string     `json:"body"`
	Assets      []Asset    `json:"assets"`
}

// Asset is a file attached to a release. Digest is GitHub's own SHA-256 of it,
// as "sha256:<hex>", and empty for files uploaded before GitHub kept one.
type Asset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	APIURL string `json:"url"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// Release returns the release for a tag.
func (c *Client) Release(ctx context.Context, credentialRepository, upstream, tag string) (Release, error) {
	var release Release
	if _, err := c.get(ctx, credentialRepository, c.endpoint(nil, repositoryEndpoint(upstream, "releases", "tags", tag)...), &release); err != nil {
		return Release{}, fmt.Errorf("read release: %w", err)
	}
	return release, nil
}

// DefaultBranch returns the default branch of an upstream repository.
func (c *Client) DefaultBranch(ctx context.Context, credentialRepository, upstream string) (string, error) {
	repository, err := c.Upstream(credentialRepository).Repository(ctx, upstream)
	if err != nil {
		return "", err
	}
	if repository.DefaultBranch == "" {
		return "", fmt.Errorf("read repository: %w: no default branch", ErrIncomplete)
	}
	return repository.DefaultBranch, nil
}

// Tag is a git tag. Object is what it points to: a commit, or the tag object of
// an annotated or signed tag.
type Tag struct {
	Name   string
	Object string
}

// Tags lists the tags of an upstream repository that start with prefix.
func (c *Client) Tags(ctx context.Context, credentialRepository, upstream, prefix string) ([]Tag, error) {
	type reference struct {
		Ref    string `json:"ref"`
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	var tags []Tag
	unknown := ""
	address := c.endpoint(paged(nil), repositoryEndpoint(upstream, "git", "matching-refs", "tags", prefix)...)
	err := eachPage(ctx, c, credentialRepository, address, func(page []reference) bool {
		for _, found := range page {
			tags = append(tags, Tag{Name: strings.TrimPrefix(found.Ref, tagReference), Object: found.Object.SHA})
			if found.Object.SHA == "" {
				unknown = found.Ref
			}
		}
		return false
	})
	if err == nil && unknown != "" {
		err = fmt.Errorf("%w: %s points to nothing", ErrIncomplete, unknown)
	}
	if err != nil {
		return nil, fmt.Errorf("list tags: %w", err)
	}
	return tags, nil
}
