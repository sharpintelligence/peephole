package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

const publicVisibility = "public"

var errNoTrialMerge = errors.New("GitHub has no trial merge of the pull request")

// Archive downloads the files of a commit as a gzip-compressed tar archive.
// An archive larger than the limit for any answer is ErrIncomplete.
func (c *Client) Archive(ctx context.Context, repository, sha string) ([]byte, error) {
	received, err := c.send(ctx, repository, http.MethodGet, c.endpoint(nil, repositoryEndpoint(repository, "tarball", sha)...), nil, nil)
	if err != nil {
		return nil, fmt.Errorf("download files: %w", withoutAddress(err))
	}
	return received.body, nil
}

// withoutAddress drops the address from a failed request, because GitHub
// redirects to one that holds a token.
func withoutAddress(err error) error {
	var failure *url.Error
	if errors.As(err, &failure) {
		return failure.Err
	}
	return err
}

// Public reports whether everyone can read a repository. It keeps peephole's
// credential from being used to read a private repository that a stranger named.
func (c *Client) Public(ctx context.Context, credentialRepository, name string) (bool, error) {
	var repository struct {
		Private    *bool  `json:"private"`
		Visibility string `json:"visibility"`
	}
	if _, err := c.get(ctx, credentialRepository, c.endpoint(nil, repositoryEndpoint(name)...), &repository); err != nil {
		return false, fmt.Errorf("read repository: %w", err)
	}
	return repository.Private != nil && !*repository.Private && repository.Visibility == publicVisibility, nil
}

// MergeCommit is GitHub's trial merge of a pull request.
type MergeCommit struct {
	SHA  string
	Base string
	Head string
}

// MergeCommit returns the trial merge of an open pull request and the two
// commits it joins. It can be behind for a moment after either of them moved.
func (c *Client) MergeCommit(ctx context.Context, repository string, number int) (MergeCommit, error) {
	var pull struct {
		SHA string `json:"merge_commit_sha"`
	}
	if _, err := c.get(ctx, repository, c.endpoint(nil, repositoryEndpoint(repository, "pulls", strconv.Itoa(number))...), &pull); err != nil {
		return MergeCommit{}, fmt.Errorf("read trial merge: %w", err)
	}
	if pull.SHA == "" {
		return MergeCommit{}, errNoTrialMerge
	}
	var commit struct {
		Parents []struct {
			SHA string `json:"sha"`
		} `json:"parents"`
	}
	if _, err := c.get(ctx, repository, c.endpoint(nil, repositoryEndpoint(repository, "git", "commits", pull.SHA)...), &commit); err != nil {
		return MergeCommit{}, fmt.Errorf("read trial merge: %w", err)
	}
	const joined = 2
	if len(commit.Parents) != joined {
		return MergeCommit{}, errNoTrialMerge
	}
	return MergeCommit{SHA: pull.SHA, Base: commit.Parents[0].SHA, Head: commit.Parents[1].SHA}, nil
}

// BranchHead returns the newest commit of a branch.
func (c *Client) BranchHead(ctx context.Context, repository, branch string) (string, error) {
	var found struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if _, err := c.get(ctx, repository, c.endpoint(nil, repositoryEndpoint(repository, "branches", branch)...), &found); err != nil {
		return "", fmt.Errorf("read branch: %w", err)
	}
	if found.Commit.SHA == "" {
		return "", fmt.Errorf("read branch: %w", ErrIncomplete)
	}
	return found.Commit.SHA, nil
}
