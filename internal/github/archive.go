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
	return c.Upstream(repository).Archive(ctx, repository, sha)
}

// Archive downloads the files of a commit as Client.Archive does.
func (u Upstream) Archive(ctx context.Context, repository, sha string) ([]byte, error) {
	received, err := u.client.send(ctx, u.credentialRepository, http.MethodGet, u.client.endpoint(nil, repositoryEndpoint(repository, "tarball", sha)...), nil, nil)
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

// Repository reads a repository that others publish, with the credential of
// credentialRepository. Whether it is Public keeps that credential from being
// used to read a private repository that a stranger named.
func (c *Client) Repository(ctx context.Context, credentialRepository, name string) (Repository, error) {
	return c.Upstream(credentialRepository).Repository(ctx, name)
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
