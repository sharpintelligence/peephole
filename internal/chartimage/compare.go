// Package chartimage finds images that a repository pins beside a Helm chart
// and that stayed at the default of the chart's old version. It compares
// values and does not know what a template does with them.
package chartimage

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	versionMark = "v"
	digestMark  = "@"
	listItem    = "[]"
	tagKey      = "tag"
	registryKey = "registry"
	afterATag   = "-_+"
	nullTag     = "!!null"
)

var (
	nameKeys   = []string{"repository", "image", "name"}
	wholeImage = regexp.MustCompile(`^([a-z0-9][A-Za-z0-9._/-]*(?::\d+/[a-z0-9._/-]+)?):([A-Za-z0-9_][A-Za-z0-9_.-]*)(?:@sha256:[0-9a-f]{64})?$`)
)

// Chart is what one version of a chart uses unless told otherwise.
type Chart struct {
	Version    string
	AppVersion string
	Values     []byte
}

// Left is an image tag that is still the default of the old chart.
type Left struct {
	Line int
	Tag  string
	New  string
}

// String implements fmt.Stringer.
func (l Left) String() string {
	return fmt.Sprintf("%d %s %s", l.Line, l.Tag, l.New)
}

// place is where a file names an image: the keys that lead to it, its name if
// it stands there, and its tag, which can be empty.
type place struct {
	keys []string
	name string
	tag  string
	line int
}

// LeftBehind returns the tags in a values file, or in an object that holds
// values, that are the default tag of the old chart or that with a build
// suffix, where the new chart has another default. A place belongs to a default
// if it ends in the same keys or names the same image. A default without a tag
// stands for the chart's appVersion or its own version, which is what charts
// put there.
func LeftBehind(old, next Chart, values []byte) []Left {
	after := placesIn(next.Values)
	written := placesIn(values)
	var found []Left
	for _, before := range placesIn(old.Values) {
		index := slices.IndexFunc(after, func(other place) bool { return slices.Equal(other.keys, before.keys) })
		if index < 0 {
			continue
		}
		oldTags, newTags := old.tagsOf(before), next.tagsOf(after[index])
		for _, own := range written {
			if own.tag == "" || !own.stands(before) || !left(own.tag, oldTags, newTags) {
				continue
			}
			entry := Left{Line: own.line, Tag: own.tag, New: newTags[0]}
			if !slices.Contains(found, entry) {
				found = append(found, entry)
			}
		}
	}
	slices.SortFunc(found, func(first, second Left) int { return first.Line - second.Line })
	return found
}

func (c Chart) tagsOf(image place) []string {
	if image.tag != "" {
		return []string{image.tag}
	}
	return slices.DeleteFunc([]string{c.AppVersion, c.Version}, func(version string) bool { return version == "" })
}

func (p place) stands(image place) bool {
	sameKeys := len(image.keys) > 0 && len(p.keys) >= len(image.keys) && slices.Equal(p.keys[len(p.keys)-len(image.keys):], image.keys)
	return sameKeys || p.name != "" && facts.Container.SamePackage(p.name, image.name)
}

// left reports whether a tag is an old default and no new one. With a build
// suffix it can belong to both, such as 1.2-r1 to 1.2 and to 1.2-r1.
func left(tag string, old, next []string) bool {
	is := func(versions []string, matches func(tag, version string) bool) bool {
		return slices.ContainsFunc(versions, func(version string) bool { return matches(tag, version) })
	}
	isNew := len(next) == 0 || is(next, same)
	return !isNew && (is(old, same) || is(old, built) && !is(next, built))
}

func same(tag, version string) bool {
	return strings.TrimPrefix(tag, versionMark) == strings.TrimPrefix(version, versionMark)
}

func built(tag, version string) bool {
	rest, found := strings.CutPrefix(strings.TrimPrefix(tag, versionMark), strings.TrimPrefix(version, versionMark))
	return found && rest != "" && strings.ContainsAny(rest[:1], afterATag)
}

// placesIn reads every document up to the first that is not YAML.
func placesIn(content []byte) []place {
	var found []place
	for decoder := yaml.NewDecoder(bytes.NewReader(content)); ; {
		var document yaml.Node
		if decoder.Decode(&document) != nil {
			return found
		}
		found = append(found, search(document.Content[0], nil)...)
	}
}

// search goes through the values as they are written. Only a tag or a name can
// be an alias. A text over several lines can be values itself, as in an Argo CD
// Application.
func search(node *yaml.Node, keys []string) []place {
	var found []place
	switch node.Kind {
	case yaml.MappingNode:
		if own, isImage := imageIn(node, keys); isImage {
			found = append(found, own)
		}
		for index := 0; index+1 < len(node.Content); index += 2 {
			found = append(found, search(node.Content[index+1], append(slices.Clone(keys), node.Content[index].Value))...)
		}
	case yaml.SequenceNode:
		for _, item := range node.Content {
			found = append(found, search(item, append(slices.Clone(keys), listItem))...)
		}
	case yaml.ScalarNode:
		if node.Style&yaml.LiteralStyle != 0 {
			for _, inner := range placesIn([]byte(node.Value)) {
				inner.line += node.Line
				found = append(found, inner)
			}
		}
		if match := wholeImage.FindStringSubmatch(node.Value); match != nil {
			found = append(found, place{keys: keys, name: match[1], tag: match[2], line: node.Line})
		}
	case yaml.DocumentNode, yaml.AliasNode:
	}
	return found
}

// imageIn reads a mapping with a tag, or with the name of an image without one.
func imageIn(mapping *yaml.Node, keys []string) (place, bool) {
	values := map[string]*yaml.Node{}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		value := mapping.Content[index+1]
		if value.Kind == yaml.AliasNode {
			value = &yaml.Node{Kind: value.Alias.Kind, Tag: value.Alias.Tag, Value: value.Alias.Value, Line: value.Line}
		}
		if value.Kind == yaml.ScalarNode && value.Tag != nullTag {
			values[mapping.Content[index].Value] = value
		}
	}
	text := func(key string) string {
		if value := values[key]; value != nil {
			return value.Value
		}
		return ""
	}
	found := place{keys: keys, line: mapping.Line}
	for _, key := range nameKeys {
		if found.name = text(key); found.name != "" {
			break
		}
	}
	if registry := text(registryKey); registry != "" && found.name != "" {
		found.name = registry + "/" + found.name
	}
	found.tag, _, _ = strings.Cut(text(tagKey), digestMark)
	if tag := values[tagKey]; tag != nil {
		found.line = tag.Line
	}
	return found, values[tagKey] != nil || text(nameKeys[0]) != ""
}
