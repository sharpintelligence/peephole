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
)

const (
	hubHost          = "docker.io"
	hubRegistry      = "registry-1.docker.io"
	hubLibrary       = "library/"
	userAgent        = "peephole (+https://github.com/sharpintelligence/peephole)"
	maxDocumentBytes = 4 << 20
	maxLayers        = 500
	digestPrefix     = "sha256:"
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

type platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
}

func (p platform) String() string {
	return p.OS + "/" + p.Architecture
}

// Image is one image for one platform. Nothing but its manifest and
// configuration has been downloaded.
type Image struct {
	Platform string
	name     name
	manifest document
	config   document
	layers   []Descriptor
}

type document struct {
	descriptor Descriptor
	content    []byte
}

type name struct {
	host       string
	repository string
}

func parseName(text string) name {
	first, rest, found := strings.Cut(text, "/")
	if !found || !strings.ContainsAny(first, ".:") && first != "localhost" {
		first, rest = hubHost, text
	}
	switch strings.ToLower(first) {
	case hubHost, "index." + hubHost, hubRegistry:
		first = hubRegistry
		if !strings.Contains(rest, "/") {
			rest = hubLibrary + rest
		}
	}
	return name{host: first, repository: rest}
}

// Resolve reads the manifest with the given digest and returns the image for
// each wanted platform that exists, in the order of platforms.
func (c *Client) Resolve(ctx context.Context, imageName, digest string, platforms []string) ([]Image, error) {
	source := &session{client: c.HTTP, name: parseName(imageName)}
	if !hostPattern.MatchString(source.name.host) || !pathPattern.MatchString(source.name.repository) || strings.Contains(source.name.repository, "..") {
		return nil, fmt.Errorf("%w: name %q", ErrUnsupported, imageName)
	}
	top, err := source.document(ctx, "manifests", Descriptor{Digest: digest})
	if err != nil {
		return nil, err
	}
	var index struct {
		MediaType string       `json:"mediaType"`
		Manifests []Descriptor `json:"manifests"`
	}
	if err := json.Unmarshal(top.content, &index); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	if len(index.Manifests) == 0 {
		return c.single(ctx, source, top, platforms)
	}
	var images []Image
	for _, wanted := range platforms {
		position := slices.IndexFunc(index.Manifests, func(entry Descriptor) bool { return entry.Platform != nil && entry.Platform.String() == wanted })
		if position < 0 {
			continue
		}
		manifest, err := source.document(ctx, "manifests", index.Manifests[position])
		if err != nil {
			return nil, err
		}
		image, err := c.read(ctx, source, manifest)
		if err != nil {
			return nil, err
		}
		if image.Platform != wanted {
			return nil, fmt.Errorf("%w: the index says %s, the image %s", ErrUnsupported, wanted, image.Platform)
		}
		images = append(images, image)
	}
	return images, nil
}

func (c *Client) single(ctx context.Context, source *session, manifest document, platforms []string) ([]Image, error) {
	image, err := c.read(ctx, source, manifest)
	if err != nil || !slices.Contains(platforms, image.Platform) {
		return nil, err
	}
	return []Image{image}, nil
}

func (c *Client) read(ctx context.Context, source *session, manifest document) (Image, error) {
	var parsed struct {
		MediaType string       `json:"mediaType"`
		Config    Descriptor   `json:"config"`
		Layers    []Descriptor `json:"layers"`
	}
	if err := json.Unmarshal(manifest.content, &parsed); err != nil {
		return Image{}, fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	if parsed.MediaType == "" {
		parsed.MediaType = ociManifest
	}
	if parsed.MediaType != ociManifest && parsed.MediaType != dockerManifest {
		return Image{}, fmt.Errorf("%w: manifest of type %q", ErrUnsupported, parsed.MediaType)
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
	config, err := source.document(ctx, "blobs", parsed.Config)
	if err != nil {
		return Image{}, err
	}
	var system platform
	if err := json.Unmarshal(config.content, &system); err != nil {
		return Image{}, fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	manifest.descriptor.MediaType = parsed.MediaType
	return Image{Platform: system.String(), name: source.name, manifest: manifest, config: config, layers: parsed.Layers}, nil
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
	body, err := s.open(ctx, kind, wanted.Digest)
	if err != nil {
		return document{}, err
	}
	defer func() { _ = body.Close() }()
	content, err := io.ReadAll(io.LimitReader(body, maxDocumentBytes+1))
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
	return document{descriptor: wanted, content: content}, nil
}

func (s *session) open(ctx context.Context, kind, digest string) (io.ReadCloser, error) {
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
	return response.Body, nil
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
