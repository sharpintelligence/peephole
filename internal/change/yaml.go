package change

import (
	"bytes"
	"errors"
	"io"
	"path"
	"regexp"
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

// yamlReader walks two documents side by side. Where their structure differs
// it simply finds nothing: the comparison of the texts reports the difference.
type yamlReader struct {
	pins []pin
}

// deploymentFile names files that deployment tools read by convention and
// that do not say themselves what they are.
var deploymentFile = regexp.MustCompile(`^(?:kustomization|values(?:[-._].+)?|(?:docker-)?compose(?:[-._].+)?|Chart)\.ya?ml$`)

// deployments are the kinds of object whose images are known to be deployed
// and nothing else. Anything not listed, such as the pipeline of a CI system
// nobody thought of, is not read.
var deployments = []string{
	"v1 Pod", "v1 PodTemplate", "v1 ReplicationController", "apps/v1 Deployment", "apps/v1 StatefulSet", "apps/v1 DaemonSet", "apps/v1 ReplicaSet",
	"batch/v1 Job", "batch/v1 CronJob", "argoproj.io/v1alpha1 Application", "argoproj.io/v1alpha1 ApplicationSet", "helm.toolkit.fluxcd.io/v2 HelmRelease",
}

func yamlReaderFor(base string) reader {
	named := deploymentFile.MatchString(base)
	return func(before, after []byte) ([]pin, []string) { return readYAML(before, after, named) }
}

func deploys(document *yaml.Node) bool {
	if document.Content[0].Kind != yaml.MappingNode {
		return false
	}
	values := entries(document.Content[0])
	return slices.Contains(deployments, text(values, "apiVersion")+" "+text(values, "kind"))
}

// Document is one document of a YAML file. Deploys reports whether peephole reads images from it.
type Document struct {
	Root    *yaml.Node
	Deploys bool
}

// Documents reads a YAML file in the way updates are read from it. It
// reports false for a file peephole does not read.
func Documents(filePath string, content []byte) ([]Document, bool) {
	parsed, ok := parseYAML(content)
	if !ok {
		return nil, false
	}
	named := deploymentFile.MatchString(path.Base(filePath))
	documents := make([]Document, len(parsed))
	for index, root := range parsed {
		documents[index] = Document{Root: root, Deploys: named || deploys(root)}
	}
	return documents, true
}

func readYAML(before, after []byte, named bool) (pins []pin, problems []string) {
	old, oldOK := parseYAML(before)
	next, nextOK := parseYAML(after)
	if !oldOK || !nextOK {
		return nil, []string{"the file is not YAML that peephole reads: it must be valid, without anchors, aliases, merge keys and repeated keys"}
	}
	var r yamlReader
	for index := range min(len(old), len(next)) {
		if named || deploys(old[index]) {
			r.compare(old[index], next[index])
		}
	}
	return r.pins, nil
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
// mean different things to different parsers. Aliases need an anchor, so
// refusing anchors refuses both.
func plain(node *yaml.Node) bool {
	if node.Anchor != "" {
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
	if len(old.Content) != len(next.Content) {
		return
	}
	if old.Kind == yaml.MappingNode {
		r.compareMapping(old, next)
		return
	}
	for index, value := range old.Content {
		if value.Value != next.Content[index].Value {
			r.wholeImage(value, next.Content[index], "")
		}
		r.compare(value, next.Content[index])
	}
}

func (r *yamlReader) compareMapping(old, next *yaml.Node) {
	var changed []string
	for index := 0; index < len(old.Content); index += 2 {
		key, oldValue, newValue := old.Content[index].Value, old.Content[index+1], next.Content[index+1]
		if oldValue.Value != newValue.Value && !r.wholeImage(oldValue, newValue, key) {
			changed = append(changed, key)
		}
		r.compare(oldValue, newValue)
	}
	if len(changed) > 0 {
		r.splitPin(entries(old), entries(next), changed)
	}
}

// wholeImage records a value that is an image. Where the key does not say
// so, the new value must have both a tag and a digest.
func (r *yamlReader) wholeImage(old, next *yaml.Node, key string) bool {
	name, before, after, ok := movedImage(old.Value, next.Value)
	if !ok || key != imageKey && (after.version == "" || after.digest == "") {
		return false
	}
	r.pins = append(r.pins, pin{datasource: facts.Container, name: name, before: before, after: after, edits: []edit{replacing(old, next)}})
	return true
}

// splitPin records an image or chart whose name, tag and digest are separate
// values of one mapping. Values of other mappings are never looked at.
func (r *yamlReader) splitPin(old, next map[string]*yaml.Node, changed []string) {
	var edits []edit
	for _, key := range changed {
		if next[key] == nil || next[key].Tag != textTag {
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
		if validParts(to) {
			r.pins = append(r.pins, pin{datasource: facts.Container, name: name, before: from, after: to, edits: edits})
			return
		}
	}
	for _, place := range chartVersions {
		name, registry := firstOf(next, place.names), firstOf(next, place.registries)
		if slices.Equal(changed, []string{place.version}) && name != "" && (registry != "" || place.registries == nil) {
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

func text(values map[string]*yaml.Node, key string) string {
	if value, found := values[key]; found {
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
