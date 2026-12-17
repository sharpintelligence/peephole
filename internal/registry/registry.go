// Package registry downloads container images by digest from registries that
// allow anonymous access, and checks every byte against that digest.
package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	hubHost          = "docker.io"
	hubRegistry      = "registry-1.docker.io"
	userAgent        = "peephole (+https://github.com/sharpintelligence/peephole)"
	maxDocumentBytes = 4 << 20
	maxLayers        = 500
	digestPrefix     = "sha256:"
	manifestKind     = "manifests"
	blobKind         = "blobs"
)

const (
	ociIndex       = "application/vnd.oci.image.index.v1+json"
	ociManifest    = "application/vnd.oci.image.manifest.v1+json"
	ociConfig      = "application/vnd.oci.image.config.v1+json"
	dockerIndex    = "application/vnd.docker.distribution.manifest.list.v2+json"
	dockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	dockerConfig   = "application/vnd.docker.container.image.v1+json"
)

var (
	// ErrTooLarge means that the image exceeds the size limit.
	ErrTooLarge = errors.New("the image is too large")
	// ErrUnsupported means that the content is not a container image this package understands.
	ErrUnsupported = errors.New("unsupported image format")
	// ErrCorrupt means that the registry sent something other than what the digest names.
	ErrCorrupt = errors.New("the content does not match its digest")
)

var (
	digestPattern  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hostPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*(:\d+)?$`)
	pathPattern    = regexp.MustCompile(`^[a-z0-9]+(?:[._/-]+[a-z0-9]+)*$`)
	challengeField = regexp.MustCompile(`(realm|service|scope)="([^"]*)"`)
	accepted       = strings.Join([]string{ociIndex, ociManifest, dockerIndex, dockerManifest}, ", ")
	layerTypes     = []string{
		"application/vnd.oci.image.layer.v1.tar", "application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.oci.image.layer.v1.tar+zstd",
		"application/vnd.docker.image.rootfs.diff.tar", "application/vnd.docker.image.rootfs.diff.tar.gzip",
	}
)

// Client downloads images. The HTTP client must be safe to use with addresses taken from a pull request.
type Client struct {
	HTTP *http.Client
	// MaxImageBytes limits the compressed size of one image.
	MaxImageBytes int64
}

// Descriptor names one piece of content.
type Descriptor struct {
	MediaType string    `json:"mediaType"`
	Digest    string    `json:"digest"`
	Size      int64     `json:"size"`
	Platform  *platform `json:"platform,omitempty"`
}

// Image is one image for one platform. Nothing but its manifest and
// configuration has been downloaded.
type Image struct {
	Platform string
	platform platform
	name     name
	manifest document
	config   document
	layers   []Descriptor
}

type document struct {
	descriptor Descriptor
	content    []byte
	servedAs   string
}

type name struct {
	host       string
	repository string
}

func parseName(text string) name {
	host, repository, _ := strings.Cut(facts.Container.Canonical(text), "/")
	if host == hubHost {
		host = hubRegistry
	}
	return name{host: host, repository: repository}
}

// Resolve reads the manifest with the given digest and returns every image it
// offers for the wanted platforms, each variant included, in a fixed order.
// Each digest is read once, and Download fetches exactly what was read.
func (c *Client) Resolve(ctx context.Context, imageName, digest string, platforms []string) ([]Image, error) {
	source := &session{client: c.HTTP, name: parseName(imageName)}
	if !hostPattern.MatchString(source.name.host) || !pathPattern.MatchString(source.name.repository) || strings.Contains(source.name.repository, "..") {
		return nil, fmt.Errorf("%w: name %q", ErrUnsupported, imageName)
	}
	top, err := source.document(ctx, manifestKind, Descriptor{Digest: digest})
	if err != nil {
		return nil, err
	}
	if err := top.checkManifestType(); err != nil {
		return nil, err
	}
	if top.descriptor.MediaType == ociManifest || top.descriptor.MediaType == dockerManifest {
		image, err := c.read(ctx, source, top)
		if err != nil || !image.platform.among(platforms) {
			return nil, err
		}
		return []Image{image}, nil
	}
	entries, err := top.entriesFor(platforms)
	if err != nil {
		return nil, err
	}
	var images []Image
	for _, entry := range entries {
		image, err := c.readEntry(ctx, source, entry)
		if err != nil {
			return nil, err
		}
		images = append(images, image)
	}
	return images, nil
}

func (c *Client) readEntry(ctx context.Context, source *session, entry Descriptor) (Image, error) {
	announced := entry.Platform.normalized()
	manifest, err := source.document(ctx, manifestKind, entry)
	if err != nil {
		return Image{}, err
	}
	if err := manifest.checkManifestType(); err != nil {
		return Image{}, err
	}
	image, err := c.read(ctx, source, manifest)
	if err != nil {
		return Image{}, err
	}
	sameVariant := announced.Variant == "" || image.platform.Variant == "" || announced.Variant == image.platform.Variant
	if announced.family() != image.platform.family() || !sameVariant {
		return Image{}, fmt.Errorf("%w: the index says %s, the image %s", ErrUnsupported, announced, image.platform)
	}
	image.Platform, image.platform = announced.String(), announced
	return image, nil
}

func (c *Client) read(ctx context.Context, source *session, manifest document) (Image, error) {
	var parsed struct {
		Config Descriptor   `json:"config"`
		Layers []Descriptor `json:"layers"`
	}
	if err := json.Unmarshal(manifest.content, &parsed); err != nil {
		return Image{}, fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	if parsed.Config.MediaType != ociConfig && parsed.Config.MediaType != dockerConfig {
		return Image{}, fmt.Errorf("%w: configuration of type %q", ErrUnsupported, parsed.Config.MediaType)
	}
	if len(parsed.Layers) == 0 || len(parsed.Layers) > maxLayers {
		return Image{}, fmt.Errorf("%w: %d layers", ErrUnsupported, len(parsed.Layers))
	}
	remaining := c.MaxImageBytes
	for _, layer := range parsed.Layers {
		if !slices.Contains(layerTypes, layer.MediaType) || !digestPattern.MatchString(layer.Digest) || layer.Size <= 0 {
			return Image{}, fmt.Errorf("%w: layer of type %q", ErrUnsupported, layer.MediaType)
		}
		if layer.Size > remaining {
			return Image{}, ErrTooLarge
		}
		remaining -= layer.Size
	}
	config, err := source.document(ctx, blobKind, parsed.Config)
	if err != nil {
		return Image{}, err
	}
	var system platform
	if err := json.Unmarshal(config.content, &system); err != nil {
		return Image{}, fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	system = system.normalized()
	return Image{Platform: system.String(), platform: system, name: source.name, manifest: manifest, config: config, layers: parsed.Layers}, nil
}

type session struct {
	client *http.Client
	name   name
	bearer string
}

func (s *session) document(ctx context.Context, kind string, wanted Descriptor) (document, error) {
	if !digestPattern.MatchString(wanted.Digest) {
		return document{}, fmt.Errorf("%w: digest %q", ErrUnsupported, wanted.Digest)
	}
	response, err := s.open(ctx, kind, wanted.Digest)
	if err != nil {
		return document{}, err
	}
	defer func() { _ = response.Body.Close() }()
	content, err := io.ReadAll(io.LimitReader(response.Body, maxDocumentBytes+1))
	if err != nil {
		return document{}, err
	}
	if len(content) > maxDocumentBytes {
		return document{}, fmt.Errorf("%w: a document of more than %d bytes", ErrUnsupported, maxDocumentBytes)
	}
	sum := sha256.Sum256(content)
	if digestPrefix+hex.EncodeToString(sum[:]) != wanted.Digest {
		return document{}, ErrCorrupt
	}
	wanted.Size = int64(len(content))
	return document{descriptor: wanted, content: content, servedAs: response.Header.Get("Content-Type")}, nil
}

func (s *session) open(ctx context.Context, kind, digest string) (*http.Response, error) {
	address := "https://" + s.name.host + "/v2/" + s.name.repository + "/" + kind + "/" + digest
	response, err := s.send(ctx, address)
	if err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusUnauthorized {
		_ = response.Body.Close()
		if s.bearer, err = s.anonymousToken(ctx, response.Header.Get("WWW-Authenticate")); err != nil {
			return nil, err
		}
		if response, err = s.send(ctx, address); err != nil {
			return nil, err
		}
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return nil, fmt.Errorf("the registry answered %d", response.StatusCode)
	}
	return response, nil
}

func (s *session) send(ctx context.Context, address string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", accepted)
	request.Header.Set("User-Agent", userAgent)
	if s.bearer != "" {
		request.Header.Set("Authorization", "Bearer "+s.bearer)
	}
	return s.client.Do(request)
}

func (s *session) anonymousToken(ctx context.Context, challenge string) (string, error) {
	fields := map[string]string{}
	for _, match := range challengeField.FindAllStringSubmatch(challenge, -1) {
		fields[match[1]] = match[2]
	}
	realm, err := url.Parse(fields["realm"])
	if err != nil || realm.Host == "" {
		return "", errors.New("the registry offers no anonymous access")
	}
	query := realm.Query()
	query.Set("service", fields["service"])
	query.Set("scope", "repository:"+s.name.repository+":pull")
	realm.RawQuery = query.Encode()
	s.bearer = ""
	response, err := s.send(ctx, realm.String())
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	var issued struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the registry refused anonymous access with %d", response.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxDocumentBytes)).Decode(&issued); err != nil {
		return "", fmt.Errorf("malformed token answer: %w", err)
	}
	if issued.Token == "" {
		return issued.AccessToken, nil
	}
	return issued.Token, nil
}
