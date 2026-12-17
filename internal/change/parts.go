package change

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	nullTag       = "!!null"
	registryKey   = "registry"
	repositoryKey = "repository"
	imageKey      = "image"
	nameKey       = "name"
	newNameKey    = "newName"
	tagKey        = "tag"
	newTagKey     = "newTag"
	digestKey     = "digest"
	digestMark    = "@"
	localRegistry = "localhost"
)

var (
	pinKeys  = []string{tagKey, newTagKey, digestKey}
	partKeys = append([]string{registryKey, repositoryKey, imageKey, nameKey, newNameKey}, pinKeys...)

	bareDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// parts are the values of one mapping that can name an image and its version.
// Open says that nobody can tell what they mean: one is not plain text, or the
// keys of Kustomize stand beside those of a chart. Values of other mappings are never looked at.
type parts struct {
	values map[string]string
	open   bool
}

func partsOf(values map[string]*yaml.Node) parts {
	found := parts{values: map[string]string{}}
	for _, key := range partKeys {
		value, present := values[key]
		switch {
		case !present, value.Tag == nullTag:
		case value.Kind != yaml.ScalarNode:
			found.open = true
		default:
			found.values[key] = value.Value
			found.open = found.open || value.Tag != textTag
		}
	}
	found.open = found.open || found.kustomize() && found.has(tagKey, repositoryKey, imageKey)
	return found
}

func (p parts) has(keys ...string) bool {
	return slices.ContainsFunc(keys, func(key string) bool { return p.values[key] != "" })
}

// kustomize reports whether the mapping has a key only Kustomize knows.
func (p parts) kustomize() bool {
	return p.has(newNameKey, newTagKey)
}

// names lists what the image can be called. A repository beside another
// image, or a registry beside a name that starts with one, can be read in
// several ways. A name counts only where nothing else names the image,
// because it mostly is a label.
func (p parts) names() []string {
	repository, image := p.values[repositoryKey], p.values[imageKey]
	var found []string
	for _, name := range []string{repository, image} {
		if name != "" && !slices.Contains(found, name) {
			found = append(found, name)
		}
	}
	if len(found) > 1 {
		found = append(found, repository+"/"+image)
	}
	if len(found) == 0 && p.values[nameKey] != "" {
		found = append(found, p.values[nameKey])
	}
	return p.withRegistry(found)
}

func (p parts) withRegistry(names []string) []string {
	registry := p.values[registryKey]
	if registry == "" {
		return names
	}
	var found []string
	for _, name := range names {
		if first, _, hasPath := strings.Cut(name, "/"); hasPath && (strings.ContainsAny(first, ".:") || first == localRegistry) {
			found = append(found, name)
		}
		found = append(found, registry+"/"+name)
	}
	return found
}

// pins lists the tag and digest a mapping can mean. The tag can hold a digest
// as well, and so can a key of its own. If they differ, either can count.
func (p parts) pins(tag string) []reference {
	version, inTag, _ := strings.Cut(p.values[tag], digestMark)
	own := p.values[digestKey]
	if bareDigest.MatchString(own) {
		own = digestAlgorithm + own
	}
	if inTag == "" || own == "" || inTag == own {
		return []reference{{version: version, digest: cmp.Or(inTag, own)}}
	}
	return []reference{{version: version, digest: inTag}, {version: version, digest: own}}
}

// readings lists every image the mapping can mean. Kustomize has its own keys
// for the name and the tag, and shares the one for the digest.
func (p parts) readings() []Pin {
	var found []Pin
	add := func(names []string, pins []reference) {
		for _, name := range names {
			for _, pin := range pins {
				found = append(found, Pin{Name: name, Tag: pin.version, Digest: pin.digest})
			}
		}
	}
	if p.has(tagKey) || p.has(digestKey) && !p.kustomize() {
		add(p.names(), p.pins(tagKey))
	}
	if p.kustomize() && p.has(newTagKey, digestKey) {
		add(p.withRegistry([]string{cmp.Or(p.values[newNameKey], p.values[nameKey])}), p.pins(newTagKey))
	}
	return found
}

// image returns what the mapping means if there is exactly one way to read
// it. It returns an empty pin if the mapping has no tag and no digest.
func (p parts) image() (Pin, bool) {
	switch found := p.readings(); {
	case p.open, len(found) > 1:
		return Pin{}, false
	case len(found) == 0:
		return Pin{}, true
	default:
		return found[0], validPin(found[0])
	}
}

func validPin(found Pin) bool {
	return imageName.MatchString(found.Name) && (found.Tag == "" || imageTag.MatchString(found.Tag)) && (found.Digest == "" || imageDigest.MatchString(found.Digest))
}

// surrounded reports whether a mapping has other keys that can say something
// else about an image written in one piece.
func (p parts) surrounded() bool {
	return p.open || p.has(registryKey, tagKey, newTagKey, digestKey)
}

// Images lists every name an image has that a mapping runs: in its value image,
// or in parts in that value or in the mapping itself. A name can still have its
// tag and digest. A lone name is a label, and Kustomize only renames images.
func Images(mapping *yaml.Node) []string {
	values := entries(mapping)
	own := partsOf(values)
	if value := values[imageKey]; value != nil && value.Kind == yaml.MappingNode {
		return partsOf(entries(value)).names()
	}
	if own.kustomize() || !own.has(repositoryKey, imageKey, tagKey, digestKey) {
		return nil
	}
	return own.names()
}
