package registry

import (
	"encoding/json"
	"fmt"
	"mime"
	"slices"
	"strings"
)

var (
	manifestTypes = []string{ociIndex, dockerIndex, ociManifest, dockerManifest}
	indexTypes    = []string{ociIndex, dockerIndex}
	indexFields   = []string{"manifests"}
	imageFields   = []string{"config", "layers", "fslayers", "blobs"}

	architectureNames = map[string]string{"x86_64": "amd64", "x86-64": "amd64", "aarch64": "arm64"}
	defaultVariants   = map[string][]string{"amd64": {"v1"}, "arm64": {"8", "v8"}}
)

type platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant,omitempty"`
}

// normalized writes a platform the way container runtimes compare it.
func (p platform) normalized() platform {
	p = platform{OS: strings.ToLower(p.OS), Architecture: strings.ToLower(p.Architecture), Variant: strings.ToLower(p.Variant)}
	if name, known := architectureNames[p.Architecture]; known {
		p.Architecture = name
	}
	if slices.Contains(defaultVariants[p.Architecture], p.Variant) {
		p.Variant = ""
	}
	return p
}

func (p platform) family() string {
	return p.OS + "/" + p.Architecture
}

func (p platform) String() string {
	if p.Variant == "" {
		return p.family()
	}
	return p.family() + "/" + p.Variant
}

func (p platform) among(platforms []string) bool {
	return slices.Contains(platforms, p.family())
}

// checkManifestType settles what a document is. Its own media type, the one
// it was announced and served with and its content must all agree, because
// programs that trust different ones would see different images.
func (d *document) checkManifestType() error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(d.content, &fields); err != nil {
		return fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	var stated struct {
		MediaType string `json:"mediaType"`
	}
	if err := json.Unmarshal(d.content, &stated); err != nil {
		return fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	served, _, err := mime.ParseMediaType(d.servedAs)
	if err != nil || !slices.Contains(manifestTypes, served) {
		return fmt.Errorf("%w: served as %q", ErrUnsupported, d.servedAs)
	}
	for _, other := range []string{stated.MediaType, d.descriptor.MediaType} {
		if other != "" && other != served {
			return fmt.Errorf("%w: both %q and %q", ErrUnsupported, served, other)
		}
	}
	required, forbidden := imageFields[:2], indexFields
	if slices.Contains(indexTypes, served) {
		required, forbidden = indexFields, imageFields
	}
	names := map[string]bool{}
	for name := range fields {
		if names[strings.ToLower(name)] {
			return fmt.Errorf("%w: %q is given twice", ErrUnsupported, name)
		}
		names[strings.ToLower(name)] = true
	}
	for _, name := range required {
		if !names[name] {
			return fmt.Errorf("%w: %s without %s", ErrUnsupported, served, name)
		}
	}
	for _, name := range forbidden {
		if names[name] {
			return fmt.Errorf("%w: %s with %s", ErrUnsupported, served, name)
		}
	}
	d.descriptor.MediaType = served
	return nil
}

// entriesFor returns the entries of an index for the wanted platforms. It
// refuses an index that leaves open which image a runtime would choose.
func (d *document) entriesFor(platforms []string) ([]Descriptor, error) {
	var index struct {
		Manifests []Descriptor `json:"manifests"`
	}
	if err := json.Unmarshal(d.content, &index); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	var entries []Descriptor
	seen := map[string]bool{}
	for _, entry := range index.Manifests {
		if entry.Platform == nil || entry.Platform.OS == "" || entry.Platform.Architecture == "" {
			return nil, fmt.Errorf("%w: an entry of the index names no platform", ErrUnsupported)
		}
		offered := entry.Platform.normalized()
		if !offered.among(platforms) {
			continue
		}
		if seen[offered.String()] {
			return nil, fmt.Errorf("%w: several entries for %s", ErrUnsupported, offered)
		}
		seen[offered.String()] = true
		if entry.MediaType != ociManifest && entry.MediaType != dockerManifest {
			return nil, fmt.Errorf("%w: entry of type %q", ErrUnsupported, entry.MediaType)
		}
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(first, second Descriptor) int {
		return strings.Compare(first.Platform.normalized().String(), second.Platform.normalized().String())
	})
	return entries, nil
}
