package chartimage

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Limits far above what real charts and values have. The content comes from
// strangers and is read in the main process.
const (
	maxFileBytes = 512 << 10
	maxNesting   = 50
	maxImages    = 2000
	maxTogether  = 5000
	maxVersion   = 128
)

const (
	registryKey    = "registry"
	repositoryKey  = "repository"
	imageKey       = "image"
	nameKey        = "name"
	tagKey         = "tag"
	versionKey     = "version"
	chartKey       = "chart"
	revisionKey    = "targetRevision"
	repoKey        = "repo"
	kindKey        = "kind"
	valuesKey      = "values"
	dependencyKey  = "dependencies"
	aliasKey       = "alias"
	listItem       = "[]"
	nullTag        = "!!null"
	digestMark     = "@"
	slash          = "/"
	applicationSet = "ApplicationSet"
)

var (
	errNotYAML   = errors.New("it is not valid YAML")
	errNotValues = errors.New("the text under values is not valid YAML")
	errTooLarge  = errors.New("it is too large")
	errTooDeep   = errors.New("it is nested too deep")
	errTooMany   = errors.New("it names too many images")

	applications = []string{"Application", applicationSet, "HelmRelease"}
	wholeImage   = regexp.MustCompile(`^([a-z0-9][A-Za-z0-9._/-]*(?::\d+/[a-z0-9._/-]+)?):([A-Za-z0-9_][A-Za-z0-9_.-]*)(?:@sha256:[0-9a-f]{64})?$`)
)

// image is where a file names an image or only its tag: the keys that lead to
// it, the registry and the repository if they stand there, and the tag, which
// can be empty. The keys of an image inside a text start in that text.
type image struct {
	keys       []string
	registry   string
	repository string
	tag        string
	line       int
	inText     bool
}

// installation is a chart that a file installs. An empty name stands for one
// that is not written there. The key is where a wrapper chart has the values
// of a dependency, and is empty for any other chart.
type installation struct {
	name string
	key  string
}

// content is what one file says about images, and about charts it installs. If
// it has references to YAML anchors, what stands below one key can also count
// below another.
type content struct {
	images        []image
	charts        []installation
	applications  int
	hasReferences bool
}

type reader struct {
	found content
	keys  []string
	base  int
	inner bool
}

// parse reads every document of a file or nothing.
func parse(text []byte) (content, error) {
	current := &reader{}
	if err := current.documents(text); err != nil {
		return content{}, err
	}
	return current.found, nil
}

func (r *reader) documents(text []byte) error {
	if len(text) > maxFileBytes {
		return errTooLarge
	}
	for decoder := yaml.NewDecoder(bytes.NewReader(text)); ; {
		var document yaml.Node
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return errNotYAML
		}
		if err := r.read(document.Content[0]); err != nil {
			return err
		}
	}
}

func (r *reader) read(node *yaml.Node) error {
	if len(r.keys) > maxNesting {
		return errTooDeep
	}
	switch node.Kind {
	case yaml.MappingNode:
		return r.mapping(node)
	case yaml.SequenceNode:
		for _, item := range node.Content {
			if err := r.below(listItem, item); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		return r.scalar(node)
	case yaml.AliasNode:
		r.found.hasReferences = true
	case yaml.DocumentNode:
	}
	return nil
}

func (r *reader) below(key string, node *yaml.Node) error {
	r.keys = append(r.keys, key)
	defer func() { r.keys = r.keys[:len(r.keys)-1] }()
	return r.read(node)
}

func (r *reader) add(found image) error {
	if len(r.found.images) >= maxImages {
		return errTooMany
	}
	found.keys, found.line, found.inText = slices.Clone(r.keys), found.line+r.base, r.inner
	r.found.images = append(r.found.images, found)
	return nil
}

func (r *reader) mapping(node *yaml.Node) error {
	values := textsOf(node)
	r.charts(values, len(r.keys) == 0)
	text := func(key string) string {
		if value := values[key]; value != nil {
			return value.Value
		}
		return ""
	}
	found := image{registry: text(registryKey), line: node.Line}
	for _, key := range []string{repositoryKey, imageKey, nameKey} {
		if found.repository = text(key); found.repository != "" {
			break
		}
	}
	found.tag, _, _ = strings.Cut(text(tagKey), digestMark)
	if tag := values[tagKey]; tag != nil {
		found.line = tag.Line
	}
	if values[tagKey] != nil || text(repositoryKey) != "" {
		if err := r.add(found); err != nil {
			return err
		}
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if err := r.below(node.Content[index].Value, node.Content[index+1]); err != nil {
			return err
		}
	}
	return nil
}

// scalar reads an image written in one piece. A text over several lines can be
// values itself, as in an Argo CD Application. A text inside such a text is
// not read again.
func (r *reader) scalar(node *yaml.Node) error {
	if node.Style&yaml.LiteralStyle != 0 && !r.inner {
		text := &reader{found: r.found, base: node.Line, inner: true}
		if err := text.documents([]byte(node.Value)); err != nil {
			if errors.Is(err, errNotYAML) {
				return r.ifValues(errNotValues)
			}
			return err
		}
		r.found = text.found
		return nil
	}
	match := wholeImage.FindStringSubmatch(node.Value)
	if match == nil || !strings.Contains(match[1], slash) && !r.underImage() {
		return nil
	}
	return r.add(image{repository: match[1], tag: match[2], line: node.Line})
}

// ifValues returns the error if the text was meant to be values. Any other
// text need not be YAML.
func (r *reader) ifValues(err error) error {
	if len(r.keys) > 0 && r.keys[len(r.keys)-1] == valuesKey {
		return err
	}
	return nil
}

func (r *reader) underImage() bool {
	return len(r.keys) > 0 && strings.HasSuffix(strings.ToLower(r.keys[len(r.keys)-1]), imageKey)
}

// charts notes a mapping that installs a chart: one with a chart and its
// version, an entry of a list of charts, or any named dependency. One that is
// vendored has no repository.
func (r *reader) charts(values map[string]*yaml.Node, isObject bool) {
	has := func(key string) bool { return values[key] != nil }
	name, isDependency := chartKey, has(nameKey) && r.inDependencies()
	if isDependency || has(nameKey) && has(versionKey) && (has(repositoryKey) || has(repoKey)) {
		name = nameKey
	} else if !has(chartKey) || !has(versionKey) && !has(revisionKey) {
		name = ""
	}
	if name != "" {
		found := installation{name: values[name].Value}
		if isDependency {
			found.key = found.name
			if has(aliasKey) && values[aliasKey].Value != "" {
				found.key = values[aliasKey].Value
			}
		}
		r.found.charts = append(r.found.charts, found)
	}
	if !isObject || !has(kindKey) || !slices.Contains(applications, values[kindKey].Value) {
		return
	}
	r.found.applications++
	if values[kindKey].Value == applicationSet {
		r.found.applications++
	}
}

func (r *reader) inDependencies() bool {
	return !r.inner && slices.Equal(r.keys, []string{dependencyKey, listItem})
}

// textsOf returns the values of a mapping that are texts, also through an alias.
func textsOf(mapping *yaml.Node) map[string]*yaml.Node {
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
	return values
}
