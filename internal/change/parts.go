package change

import (
	"cmp"
	"fmt"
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

	bareDigest   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	extraSlashes = regexp.MustCompile(`/+`)
)

// parts are the values of one mapping that can name an image and its version.
// Open says that nobody can tell what they mean: one is not plain text, a tag
// ends where its digest should start, or the keys of Kustomize stand beside
// those of a chart or a digest Kustomize does not understand. Values of other mappings are never looked at.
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
	unfinished := slices.ContainsFunc([]string{tagKey, newTagKey}, func(key string) bool { return strings.HasSuffix(found.values[key], digestMark) })
	mixed := found.kustomize() && (found.has(tagKey, repositoryKey, imageKey) || bareDigest.MatchString(found.values[digestKey]))
	found.open = found.open || unfinished || mixed
	return found
}

// form says which keys hold the tag and the digest and how they are written.
// An update that changes it can end in a reference nobody can pull, depending
// on how a chart puts the values together.
func (p parts) form() string {
	var form []string
	for _, key := range pinKeys {
		version, digest, _ := strings.Cut(p.values[key], digestMark)
		if key == digestKey {
			version, digest = "", p.values[key]
		}
		form = append(form, fmt.Sprintf("%t/%t/%t", version != "", digest != "", bareDigest.MatchString(digest)))
	}
	return strings.Join(form, " ")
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

// everyName adds what is too unlikely to be what an update means, but worth
// looking for: the name as the last part or as the whole, without doubled slashes.
func (p parts) everyName() []string {
	found := p.names()
	if name := p.values[nameKey]; name != "" && p.has(repositoryKey) {
		found = append(found, p.withRegistry([]string{p.values[repositoryKey] + "/" + name})...)
		if strings.Contains(name, "/") {
			found = append(found, p.withRegistry([]string{name})...)
		}
	}
	for index, name := range found {
		found[index] = extraSlashes.ReplaceAllString(name, "/")
	}
	return found
}

// wholeImages lists images written in one piece that the mapping may put
// behind a registry or a repository.
func (p parts) wholeImages() []Pin {
	var found []Pin
	for _, key := range []string{repositoryKey, imageKey, nameKey} {
		match := imageReference.FindStringSubmatch(p.values[key])
		if match == nil || match[2] == "" && match[3] == "" {
			continue
		}
		for _, front := range []string{registryKey, repositoryKey} {
			if front != key && p.has(front) {
				found = append(found, Pin{Name: extraSlashes.ReplaceAllString(p.values[front]+"/"+match[1], "/"), Tag: match[2], Digest: match[3]})
			}
		}
	}
	return found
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

// readings lists every image the mapping can mean to an update.
func (p parts) readings() []Pin {
	return p.pinned(p.names())
}

// everyReading lists more, for the search for pins that were left behind.
func (p parts) everyReading() []Pin {
	return append(p.pinned(p.everyName()), p.wholeImages()...)
}

// pinned puts names and pins together. Kustomize has its own keys for the name
// and the tag, and shares the one for the digest.
func (p parts) pinned(names []string) []Pin {
	var found []Pin
	add := func(names []string, pins []reference) {
		for _, name := range names {
			for _, pin := range pins {
				found = append(found, Pin{Name: name, Tag: pin.version, Digest: pin.digest})
			}
		}
	}
	if p.has(tagKey) || p.has(digestKey) && !p.kustomize() {
		add(names, p.pins(tagKey))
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
// else about an image that one key holds in one piece.
func (p parts) surrounded(key string) bool {
	if p.open || p.has(registryKey, tagKey, digestKey) {
		return true
	}
	return slices.ContainsFunc([]string{repositoryKey, imageKey}, func(other string) bool { return p.has(other) && p.values[other] != p.values[key] })
}

// Images lists every name an image has that a mapping runs: in its value image,
// or in parts in that value or in the mapping itself. A name can still have its
// tag and digest. A lone name is a label, and Kustomize only renames images.
func Images(mapping *yaml.Node) []string {
	values := entries(mapping)
	own := partsOf(values)
	if value := values[imageKey]; value != nil && value.Kind == yaml.MappingNode {
		return partsOf(entries(value)).everyName()
	}
	if own.kustomize() || !own.has(repositoryKey, imageKey, tagKey, digestKey) {
		return nil
	}
	return own.everyName()
}
