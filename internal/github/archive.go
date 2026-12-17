package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

const publicVisibility = "public"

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
