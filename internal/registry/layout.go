package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	layoutFile       = "oci-layout"
	layoutText       = `{"imageLayoutVersion":"1.0.0"}`
	indexFile        = "index.json"
	blobDirectory    = "blobs/sha256"
	directoryMode    = 0o700
	fileMode         = 0o600
	supportedVersion = 2
)

// Download writes the image to directory in the OCI layout, which scanners read without a network.
func (c *Client) Download(ctx context.Context, image Image, directory string) error {
	blobs := filepath.Join(directory, filepath.FromSlash(blobDirectory))
	if err := os.MkdirAll(blobs, directoryMode); err != nil {
		return err
	}
	index, err := json.Marshal(struct {
		SchemaVersion int          `json:"schemaVersion"`
		MediaType     string       `json:"mediaType"`
		Manifests     []Descriptor `json:"manifests"`
	}{supportedVersion, ociIndex, []Descriptor{image.manifest.descriptor}})
	if err != nil {
		return err
	}
	for path, content := range map[string][]byte{
		filepath.Join(directory, layoutFile):              []byte(layoutText),
		filepath.Join(directory, indexFile):               index,
		blobPath(blobs, image.manifest.descriptor.Digest): image.manifest.content,
		blobPath(blobs, image.config.descriptor.Digest):   image.config.content,
	} {
		if err := os.WriteFile(path, content, fileMode); err != nil {
			return err
		}
	}
	source := &session{client: c.HTTP, name: image.name}
	for _, layer := range image.layers {
		if err := source.saveLayer(ctx, layer, blobPath(blobs, layer.Digest)); err != nil {
			return fmt.Errorf("layer %s: %w", layer.Digest, err)
		}
	}
	return nil
}

func blobPath(blobs, digest string) string {
	return filepath.Join(blobs, strings.TrimPrefix(digest, digestPrefix))
}

func (s *session) saveLayer(ctx context.Context, layer Descriptor, path string) error {
	response, err := s.open(ctx, blobKind, layer.Digest)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	file, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fileMode)
	if err != nil {
		return err
	}
	sum := sha256.New()
	written, err := io.Copy(io.MultiWriter(file, sum), io.LimitReader(response.Body, layer.Size+1))
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if written != layer.Size || digestPrefix+hex.EncodeToString(sum.Sum(nil)) != layer.Digest {
		return ErrCorrupt
	}
	return nil
}
