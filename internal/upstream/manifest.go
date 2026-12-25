package upstream

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

const (
	digestAlgorithm     = "sha256:"
	maxPlatforms        = 100
	unspecifiedPlatform = "unknown"
	goneText            = "can no longer be pulled from the registry"
)

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// manifestReader reads manifests of one image and keeps the anonymous token
// the registry asked for.
type manifestReader struct {
	resolver *Resolver
	image    imageName
	bearer   string
}

type platformManifest struct {
	digest string
	name   string
}

func (m *manifestReader) read(ctx context.Context, method, reference string) (http.Header, []byte, error) {
	return m.ask(ctx, method, "/manifests/"+reference, manifestFormats, maxResponseBytes)
}

// ask sends a request about the image, with an anonymous token if the registry wants one.
func (m *manifestReader) ask(ctx context.Context, method, path, formats string, limit int) (http.Header, []byte, error) {
	address := secureScheme + m.image.host() + "/v2/" + m.image.repository + path
	header := http.Header{"Accept": {formats}}
	if m.bearer != "" {
		header.Set("Authorization", "Bearer "+m.bearer)
	}
	answered, body, err := m.resolver.fetchUpTo(ctx, method, address, header, limit)
	if isStatus(err, http.StatusUnauthorized) {
		m.bearer, err = m.resolver.anonymousToken(ctx, m.image, answered.Get(authenticate))
		if err != nil {
			return nil, nil, err
		}
		header.Set("Authorization", "Bearer "+m.bearer)
		answered, body, err = m.resolver.fetchUpTo(ctx, method, address, header, limit)
	}
	if isStatus(err, http.StatusUnauthorized) || isStatus(err, http.StatusForbidden) {
		return nil, nil, fmt.Errorf("%w: access denied", errUnsupported)
	}
	return answered, body, err
}

// gone says which part of an image can no longer be pulled. An image for
// several platforms is complete only with the manifest of each, and registries
// can delete those one by one.
func (m *manifestReader) gone(ctx context.Context, digest string) (string, error) {
	platforms, err := m.platforms(ctx, digest)
	if errors.Is(err, errMissing) {
		return "the pinned content " + goneText, nil
	}
	if err != nil {
		return "", err
	}
	for _, platform := range platforms {
		_, _, err := m.read(ctx, http.MethodHead, platform.digest)
		if errors.Is(err, errMissing) {
			return "the pinned content for " + platform.name + " " + goneText, nil
		}
		if err != nil {
			return "", err
		}
	}
	return "", nil
}

// platforms lists the manifests an image consists of. The digest fixes the
// list, so it is downloaded once; after that only its presence is checked.
func (m *manifestReader) platforms(ctx context.Context, digest string) ([]platformManifest, error) {
	m.resolver.mutex.Lock()
	known, remembered := m.resolver.indexes[digest]
	m.resolver.mutex.Unlock()
	if remembered {
		_, _, err := m.read(ctx, http.MethodHead, digest)
		return known, err
	}
	_, body, err := m.read(ctx, http.MethodGet, digest)
	if err != nil {
		return nil, err
	}
	platforms, err := parsePlatforms(body, digest)
	if err != nil {
		return nil, err
	}
	m.resolver.mutex.Lock()
	defer m.resolver.mutex.Unlock()
	if len(m.resolver.indexes) >= maxCachedReleases {
		clear(m.resolver.indexes)
	}
	m.resolver.indexes[digest] = platforms
	return platforms, nil
}

// sameContent reports whether a tag that serves one digest gives every
// platform what a tag that serves the other gives it. That is so for the same
// digest, and for two indexes if the first has every platform manifest of the
// other; it may have more. Entries without a platform, such as attestations,
// are not what a platform gets. Any other difference is one, also between two
// images for a single platform.
func (m *manifestReader) sameContent(ctx context.Context, served, other string) (bool, error) {
	if !digestPattern.MatchString(served) || !digestPattern.MatchString(other) {
		return false, fmt.Errorf("%w: a tag without a usable digest", errUnsupported)
	}
	if served == other {
		return true, nil
	}
	own, err := m.platforms(ctx, served)
	if err != nil {
		return false, err
	}
	others, err := m.platforms(ctx, other)
	if err != nil {
		return false, err
	}
	missesOne := slices.ContainsFunc(others, func(platform platformManifest) bool { return !slices.Contains(own, platform) })
	return len(own) > 0 && len(others) > 0 && !missesOne, nil
}

func parsePlatforms(body []byte, digest string) ([]platformManifest, error) {
	sum := sha256.Sum256(body)
	if digestAlgorithm+hex.EncodeToString(sum[:]) != digest {
		return nil, errors.New("the registry served other content for a digest")
	}
	var index struct {
		Manifests []struct {
			Digest   string `json:"digest"`
			Platform struct {
				System       string `json:"os"`
				Architecture string `json:"architecture"`
				Variant      string `json:"variant"`
			} `json:"platform"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(body, &index); err != nil {
		return nil, fmt.Errorf("malformed manifest: %w", err)
	}
	if len(index.Manifests) > maxPlatforms {
		return nil, fmt.Errorf("%w: %d platforms", errUnsupported, len(index.Manifests))
	}
	var platforms []platformManifest
	for _, manifest := range index.Manifests {
		if manifest.Platform.System == unspecifiedPlatform {
			continue
		}
		if !digestPattern.MatchString(manifest.Digest) {
			return nil, fmt.Errorf("%w: a platform has no usable digest", errUnsupported)
		}
		name := strings.Trim(strings.Join([]string{manifest.Platform.System, manifest.Platform.Architecture, manifest.Platform.Variant}, "/"), "/")
		if name == "" {
			name = manifest.Digest
		}
		platforms = append(platforms, platformManifest{digest: manifest.Digest, name: name})
	}
	return platforms, nil
}
