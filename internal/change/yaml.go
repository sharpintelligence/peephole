package change

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	textTag     = "!!str"
	mergeKey    = "<<"
	imageKey    = "image"
	registryKey = "registry"
	tagKey      = "tag"
	newTagKey   = "newTag"
	digestKey   = "digest"
	chartKey    = "chart"
)

// A place that holds an image in parts: which keys name it, the first one
// present counts, and which keys hold its tag and digest.
var splitImages = []struct{ names, pins []string }{
	{names: []string{"repository", imageKey}, pins: []string{tagKey, digestKey}},
	{names: []string{"newName", "name"}, pins: []string{newTagKey, digestKey}},
}

// A place that holds a chart version.
var chartVersions = []struct {
	version    string
	names      []string
	registries []string
}{
	{version: "targetRevision", names: []string{chartKey}, registries: []string{"repoURL"}},
	{version: "version", names: []string{chartKey, "name"}, registries: []string{"repository"}},
	{version: "version", names: []string{chartKey}, registries: nil},
}

// yamlReader compares two documents that must have the same structure.
type yamlReader struct {
	pins    []pin
	problem string
}

func readYAML(before, after []byte) (pins []pin, problem string) {
	old, oldOK := parseYAML(before)
	next, nextOK := parseYAML(after)
	if !oldOK || !nextOK {
		return nil, "the file is not YAML that peephole reads: it must be valid, without anchors, aliases and repeated keys"
	}
	if len(old) != len(next) {
		return nil, "a document was added or removed"
	}
	var r yamlReader
	for index := range old {
		r.compare(old[index], next[index])
	}
	return r.pins, r.problem
}

func parseYAML(content []byte) (documents []*yaml.Node, ok bool) {
	for decoder := yaml.NewDecoder(bytes.NewReader(content)); ; {
		var document yaml.Node
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return documents, true
		}
		if err != nil || !plain(&document) {
			return nil, false
		}
		documents = append(documents, &document)
	}
}

// plain refuses what could make one text mean something in several places, or
// mean different things to different parsers.
func plain(node *yaml.Node) bool {
	if node.Kind == yaml.AliasNode || node.Anchor != "" {
		return false
	}
	if node.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for index := 0; index < len(node.Content); index += 2 {
			key := node.Content[index]
			if key.Kind != yaml.ScalarNode || seen[key.Value] || key.Value == mergeKey {
				return false
			}
			seen[key.Value] = true
		}
	}
	return !slices.ContainsFunc(node.Content, func(child *yaml.Node) bool { return !plain(child) })
}

func (r *yamlReader) compare(old, next *yaml.Node) {
	if old.Kind != next.Kind || old.Tag != next.Tag || old.Style != next.Style || len(old.Content) != len(next.Content) {
		r.problem = "the structure of the file changed"
		return
	}
	if old.Kind == yaml.MappingNode {
		r.compareMapping(old, next)
		return
	}
	for index := range old.Content {
		if old.Content[index].Kind == yaml.ScalarNode && old.Content[index].Value != next.Content[index].Value {
			r.wholeImage(old.Content[index], next.Content[index], "")
			continue
		}
		r.compare(old.Content[index], next.Content[index])
	}
}

func (r *yamlReader) compareMapping(old, next *yaml.Node) {
	var changed []string
	for index := 0; index < len(old.Content); index += 2 {
		key, oldValue, newValue := old.Content[index].Value, old.Content[index+1], next.Content[index+1]
		if key != next.Content[index].Value {
			r.problem = "the structure of the file changed"
			return
		}
		if oldValue.Kind != yaml.ScalarNode || newValue.Kind != yaml.ScalarNode {
			r.compare(oldValue, newValue)
			continue
		}
		if oldValue.Value != newValue.Value && !r.wholeImage(oldValue, newValue, key) {
			changed = append(changed, key)
		}
	}
	if len(changed) > 0 {
		r.splitPin(entries(old), entries(next), changed)
	}
}

// wholeImage records a value that is an image with its tag or digest. Where
// the key does not say so, it must have both.
func (r *yamlReader) wholeImage(old, next *yaml.Node, key string) bool {
	oldName, from, oldOK := parseImage(old.Value)
	newName, to, newOK := parseImage(next.Value)
	complete := from.version != "" && from.digest != "" && to.version != "" && to.digest != ""
	named := key == imageKey && (from.version != "" || from.digest != "") && (to.version != "" || to.digest != "")
	if !isText(old) || !isText(next) || !oldOK || !newOK || oldName != newName || !complete && !named {
		return false
	}
	r.pins = append(r.pins, pin{datasource: facts.Container, name: newName, before: from, after: to, edits: []edit{replacing(old, next)}})
	return true
}

// splitPin records an image or chart whose name, tag and digest are separate
// values of one mapping. Values of other mappings are never looked at.
func (r *yamlReader) splitPin(old, next map[string]*yaml.Node, changed []string) {
	var edits []edit
	for _, key := range changed {
		if !isText(old[key]) || !isText(next[key]) {
			return
		}
		edits = append(edits, replacing(old[key], next[key]))
	}
	for _, place := range splitImages {
		name := firstOf(next, place.names)
		if registry := text(next, registryKey); registry != "" {
			name = registry + "/" + name
		}
		if slices.ContainsFunc(changed, func(key string) bool { return !slices.Contains(place.pins, key) }) || !imageName.MatchString(name) {
			continue
		}
		from, to := partsOf(old, place.pins), partsOf(next, place.pins)
		if validParts(from) && validParts(to) {
			r.pins = append(r.pins, pin{datasource: facts.Container, name: name, before: from, after: to, edits: edits})
			return
		}
	}
	for _, place := range chartVersions {
		name, registry := firstOf(next, place.names), firstOf(next, place.registries)
		if len(changed) == 1 && changed[0] == place.version && name != "" && (registry != "" || place.registries == nil) {
			r.pins = append(r.pins, pin{
				datasource: facts.Helm, registry: strings.TrimSuffix(registry, "/"), name: name, edits: edits,
				before: reference{version: text(old, place.version)}, after: reference{version: text(next, place.version)},
			})
			return
		}
	}
}

func partsOf(values map[string]*yaml.Node, keys []string) reference {
	return reference{version: text(values, keys[0]), digest: text(values, keys[1])}
}

func validParts(found reference) bool {
	return (found.version == "" || imageTag.MatchString(found.version)) && (found.digest == "" || imageDigest.MatchString(found.digest))
}

func entries(mapping *yaml.Node) map[string]*yaml.Node {
	values := map[string]*yaml.Node{}
	for index := 0; index < len(mapping.Content); index += 2 {
		values[mapping.Content[index].Value] = mapping.Content[index+1]
	}
	return values
}

func isText(node *yaml.Node) bool {
	return node.Kind == yaml.ScalarNode && node.Tag == textTag
}

func text(values map[string]*yaml.Node, key string) string {
	if value, found := values[key]; found && isText(value) {
		return value.Value
	}
	return ""
}

func firstOf(values map[string]*yaml.Node, keys []string) string {
	for _, key := range keys {
		if value := text(values, key); value != "" {
			return value
		}
	}
	return ""
}

func replacing(old, next *yaml.Node) edit {
	const quote = 1
	column := old.Column - 1
	if old.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0 {
		column += quote
	}
	return edit{line: old.Line - 1, column: column, before: old.Value, after: next.Value}
}
