package github

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

const base64Encoding = "base64"

// Modes git gives to the entries of a tree.
const (
	ModeFile       = "100644"
	ModeExecutable = "100755"
)

// TreeEntry is one file, link or submodule of a commit.
type TreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size int64  `json:"size"`
}

// Regular reports whether the entry is a file and not a link or submodule.
func (e TreeEntry) Regular() bool {
	return e.Mode == ModeFile || e.Mode == ModeExecutable
}

// MergeBase returns the commit a branch started from.
func (c *Client) MergeBase(ctx context.Context, repository, base, head string) (string, error) {
	var comparison struct {
		MergeBase struct {
			SHA string `json:"sha"`
		} `json:"merge_base_commit"`
	}
	query := url.Values{"per_page": {"1"}}
	if _, err := c.get(ctx, repository, c.endpoint(query, repositoryEndpoint(repository, "compare", base+"..."+head)...), &comparison); err != nil {
		return "", fmt.Errorf("find merge base: %w", err)
	}
	if comparison.MergeBase.SHA == "" {
		return "", fmt.Errorf("find merge base: %w", ErrIncomplete)
	}
	return comparison.MergeBase.SHA, nil
}

// Tree lists every file of a commit, without directories.
func (c *Client) Tree(ctx context.Context, repository, commit string) ([]TreeEntry, error) {
	return c.Upstream(repository).Tree(ctx, repository, commit)
}

// Tree lists every file of a commit, without directories.
func (u Upstream) Tree(ctx context.Context, repository, commit string) ([]TreeEntry, error) {
	var tree struct {
		Entries   []TreeEntry `json:"tree"`
		Truncated bool        `json:"truncated"`
	}
	if _, err := u.client.get(ctx, u.credentialRepository, u.client.endpoint(url.Values{"recursive": {"1"}}, repositoryEndpoint(repository, "git", "trees", commit)...), &tree); err != nil {
		return nil, fmt.Errorf("list files: %w", err)
	}
	if tree.Truncated || len(tree.Entries) == 0 {
		return nil, fmt.Errorf("list files: %w", ErrIncomplete)
	}
	var entries []TreeEntry
	for _, entry := range tree.Entries {
		if entry.Type != "tree" {
			entries = append(entries, entry)
		}
	}
	return entries, nil
}

// Blob returns the content of a file.
func (c *Client) Blob(ctx context.Context, repository, sha string) ([]byte, error) {
	return c.Upstream(repository).Blob(ctx, repository, sha)
}

// Blob returns the content of a file.
func (u Upstream) Blob(ctx context.Context, repository, sha string) ([]byte, error) {
	var blob struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if _, err := u.client.get(ctx, u.credentialRepository, u.client.endpoint(nil, repositoryEndpoint(repository, "git", "blobs", sha)...), &blob); err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}
	if blob.Encoding != base64Encoding {
		return nil, fmt.Errorf("read file: %w: encoding %q", ErrIncomplete, blob.Encoding)
	}
	content, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(blob.Content, "\n", ""))
	if err != nil {
		return nil, fmt.Errorf("read file: %w: %w", ErrIncomplete, err)
	}
	return content, nil
}
