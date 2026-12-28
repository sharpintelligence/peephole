package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const (
	// MaxFileBytes is the size of the largest file that File reads.
	MaxFileBytes = 512 << 10

	contentFile   = "file"
	contentBase64 = "base64"
)

var (
	// ErrTooLarge means that a file has more than MaxFileBytes.
	ErrTooLarge = errors.New("the file is too large")
	// ErrNoFile means that a path is there and is no file, such as a directory,
	// a submodule or a link that leads to none.
	ErrNoFile = errors.New("the path is not a file")

	objectName = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
)

// File is a file of a repository. URL is where GitHub shows it.
type File struct {
	Content []byte
	URL     string
}

// File reads one file of an upstream repository, see Upstream.File.
func (c *Client) File(ctx context.Context, credentialRepository, upstream, object, path string) (File, error) {
	return c.Upstream(credentialRepository).File(ctx, upstream, object, path)
}

// File reads the file at a path from the root of a repository, as it is at a
// commit or at the commit of a tag object. It takes the full name of that
// object and never that of a branch or a tag, whose content can change. A link
// to a file of the same repository is read as that file, because GitHub answers
// with its content.
func (u Upstream) File(ctx context.Context, repository, object, path string) (File, error) {
	if !objectName.MatchString(object) {
		return File{}, fmt.Errorf("read file: %w: %q is not the full name of an object", ErrIncomplete, object)
	}
	var answer json.RawMessage
	segments := append([]string{"contents"}, strings.Split(path, "/")...)
	if err := u.get(ctx, &answer, url.Values{"ref": {object}}, repositoryEndpoint(repository, segments...)...); err != nil {
		return File{}, fmt.Errorf("read file: %w", err)
	}
	if strings.HasPrefix(string(answer), "[") {
		return File{}, fmt.Errorf("read file: %w: it is a directory", ErrNoFile)
	}
	var found struct {
		Type     string `json:"type"`
		Path     string `json:"path"`
		Encoding string `json:"encoding"`
		Size     int    `json:"size"`
		Content  string `json:"content"`
		URL      string `json:"html_url"`
	}
	if err := json.Unmarshal(answer, &found); err != nil {
		return File{}, fmt.Errorf("read file: %w: %w", ErrIncomplete, err)
	}
	switch {
	case found.Path != path || found.Type == "":
		return File{}, fmt.Errorf("read file: %w: the answer is about %q", ErrIncomplete, found.Path)
	case found.Type != contentFile:
		return File{}, fmt.Errorf("read file: %w: it is a %q", ErrNoFile, found.Type)
	case found.Size > MaxFileBytes:
		return File{}, fmt.Errorf("read file: %w: it has %d bytes", ErrTooLarge, found.Size)
	}
	content, err := base64.StdEncoding.DecodeString(found.Content)
	if err != nil || found.Encoding != contentBase64 || len(content) != found.Size {
		return File{}, fmt.Errorf("read file: %w: %d bytes of %d in the encoding %q", ErrIncomplete, len(content), found.Size, found.Encoding)
	}
	return File{Content: content, URL: found.URL}, nil
}
