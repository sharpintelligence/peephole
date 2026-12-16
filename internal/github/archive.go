package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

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
