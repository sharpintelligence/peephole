package github

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

const (
	base64Encoding = "base64"

	// maxSearchedCommits is how many commits are searched for one. It takes eleven requests.
	maxSearchedCommits = 1000
)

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

// Commit is a commit with its message and what it was made on top of.
type Commit struct {
	SHA     string
	Message string
	Parents []string
}

// Commit reads one commit.
func (c *Client) Commit(ctx context.Context, repository, sha string) (Commit, error) {
	var found struct {
		SHA     string `json:"sha"`
		Message string `json:"message"`
		Parents []struct {
			SHA string `json:"sha"`
		} `json:"parents"`
	}
	if _, err := c.get(ctx, repository, c.endpoint(nil, repositoryEndpoint(repository, "git", "commits", sha)...), &found); err != nil {
		return Commit{}, fmt.Errorf("read commit: %w", err)
	}
	if found.SHA != sha {
		return Commit{}, fmt.Errorf("read commit: %w", ErrIncomplete)
	}
	commit := Commit{SHA: sha, Message: found.Message}
	for _, parent := range found.Parents {
		commit.Parents = append(commit.Parents, parent.SHA)
	}
	return commit, nil
}

// CommitSince returns the first commit that a branch got after base and that is
// wanted, oldest first. That there is none is certain only without an error: the
// error is ErrRewritten if the branch does not contain base any more, and
// ErrIncomplete if it got more commits than are searched.
func (c *Client) CommitSince(ctx context.Context, repository, base, branch string, wanted func(Commit) bool) (found Commit, exists bool, err error) {
	head, err := c.BranchHead(ctx, repository, branch)
	if err != nil {
		return Commit{}, false, err
	}
	read, last := 0, base
	var page commitsSince
	address := c.endpoint(paged(nil), repositoryEndpoint(repository, "compare", base+"..."+head)...)
	err = eachPage(ctx, c, repository, address, func(next commitsSince) bool {
		page = next
		for _, listed := range page.Commits {
			read, last = read+1, listed.SHA
			commit := Commit{SHA: listed.SHA, Message: listed.Commit.Message}
			for _, parent := range listed.Parents {
				commit.Parents = append(commit.Parents, parent.SHA)
			}
			if page.contains() && wanted(commit) {
				found, exists = commit, true
				return true
			}
		}
		return !page.contains() || page.AheadBy > maxSearchedCommits
	})
	switch {
	case err != nil:
		return Commit{}, false, fmt.Errorf("search the commits since %s: %w", base, err)
	case exists:
		return found, true, nil
	case page.Status == "diverged" || page.Status == "behind":
		return Commit{}, false, fmt.Errorf("search the commits since %s: %w", base, ErrRewritten)
	case read != page.AheadBy || last != head:
		return Commit{}, false, fmt.Errorf("search the commits since %s: %w: %d of %d commits", base, ErrIncomplete, read, page.AheadBy)
	}
	return Commit{}, false, nil
}

// commitsSince is a part of GitHub's comparison of a commit with a later one.
// AheadBy is the real number of commits, which total_commits is not above 10,000.
type commitsSince struct {
	Status  string `json:"status"`
	AheadBy int    `json:"ahead_by"`
	Commits []struct {
		SHA    string `json:"sha"`
		Commit struct {
			Message string `json:"message"`
		} `json:"commit"`
		Parents []struct {
			SHA string `json:"sha"`
		} `json:"parents"`
	} `json:"commits"`
}

// contains reports whether the later commit contains the earlier one.
func (c commitsSince) contains() bool { return c.Status == "ahead" || c.Status == "identical" }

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
