package renderworker

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
)

const (
	generatorsField = "generators"
	builtinPlugin   = "builtin"
	inlineEntry     = "an inline generator"
)

var (
	baseFields        = []string{"resources", "components", "bases"}
	pluginFields      = []string{generatorsField, "transformers", "validators"}
	unsupportedFields = []string{"helmCharts", "helmChartInflationGenerator", "helmGlobals"}
	harmlessFields    = slices.Concat(baseFields, []string{"images", generatorsField})
)

var errNotObject = errors.New("not an object")

// inspection is what is known about one version before it is rendered.
type inspection struct {
	files    *fileSet
	used     map[string]bool
	leftOut  map[string]string
	settings map[string]string
	visited  map[string]bool
}

func newInspection(files *fileSet) *inspection {
	return &inspection{files: files, used: map[string]bool{}, leftOut: map[string]string{}, settings: map[string]string{}, visited: map[string]bool{}}
}

// kustomization follows every local and downloaded base of the directory,
// takes out generators that need a plugin and points remote entries at their
// downloaded copy.
func (i *inspection) kustomization(directory string) error {
	if i.visited[directory] {
		return nil
	}
	i.visited[directory] = true
	index := slices.IndexFunc(render.KustomizationNames, func(name string) bool { return i.files.has(path.Join(directory, name)) })
	if index < 0 {
		return failed(facts.LayoutUnsupported, "%s has no kustomization", directory)
	}
	file := path.Join(directory, render.KustomizationNames[index])
	i.used[file] = true
	var content map[string]any
	if err := yaml.Unmarshal(i.files.files[file], &content); err != nil {
		return failed(facts.RenderFailed, "%s cannot be read", file)
	}
	for _, field := range unsupportedFields {
		if content[field] != nil {
			return failed(facts.LayoutUnsupported, "%s uses %s", file, field)
		}
	}
	changes := edits{moved: map[string]string{}, dropped: map[string]bool{}}
	for _, field := range baseFields {
		if err := i.bases(directory, content, field, changes); err != nil {
			return err
		}
	}
	for _, field := range pluginFields {
		if err := i.plugins(directory, content, field, changes); err != nil {
			return err
		}
	}
	if err := changes.apply(i.files.files, file); err != nil {
		return err
	}
	i.markUsed(directory, content)
	for _, field := range harmlessFields {
		delete(content, field)
	}
	settings, err := yaml.Marshal(content)
	if err != nil {
		return err
	}
	i.settings[file] = string(settings)
	return nil
}

// edits are applied to the parsed text, so that everything else keeps its exact spelling.
type edits struct {
	moved   map[string]string
	dropped map[string]bool
}

func (e edits) apply(files map[string][]byte, file string) error {
	if len(e.moved)+len(e.dropped) == 0 {
		return nil
	}
	var document yaml.Node
	if err := yaml.Unmarshal(files[file], &document); err != nil {
		return err
	}
	fields := document.Content[0].Content
	for index := 0; index+1 < len(fields); index += 2 {
		if entries := fields[index+1]; fields[index].Value == generatorsField {
			entries.Content = slices.DeleteFunc(entries.Content, func(entry *yaml.Node) bool { return e.dropped[entry.Value] })
		} else if slices.Contains(baseFields, fields[index].Value) {
			for _, entry := range entries.Content {
				entry.Value = cmp.Or(e.moved[entry.Value], entry.Value)
			}
		}
	}
	rewritten, err := yaml.Marshal(&document)
	files[file] = rewritten
	return err
}

func (i *inspection) bases(directory string, content map[string]any, field string, changes edits) error {
	entries, _ := content[field].([]any)
	for _, value := range entries {
		entry, _ := value.(string)
		target := i.files.remotes[entry]
		if target == "" && render.IsRemote(entry) {
			return failed(facts.SourceUnpinned, "%s is remote content that does not name a commit of a public GitHub repository, or is named by one", entry)
		}
		if target != "" {
			changes.moved[entry] = strings.Repeat("../", depth(directory)) + target
		} else {
			local, err := render.Within(directory, entry)
			if err != nil {
				return failed(facts.PathUnsafe, "%v", err)
			}
			target = local
		}
		if i.files.has(target) {
			i.used[target] = true
			continue
		}
		if i.files.directories[target] {
			if err := i.kustomization(target); err != nil {
				return err
			}
		}
	}
	return nil
}

func depth(directory string) int {
	if directory == "." {
		return 0
	}
	return strings.Count(directory, "/") + 1
}

func (i *inspection) plugins(directory string, content map[string]any, field string, changes edits) error {
	entries, _ := content[field].([]any)
	for _, value := range entries {
		entry, _ := value.(string)
		name, definition := inlineEntry, []byte(entry)
		if local, err := render.Within(directory, entry); err == nil && i.files.has(local) {
			name, definition = local, i.files.files[local]
		}
		documents, err := readDocuments(definition)
		if err != nil {
			return failed(facts.LayoutUnsupported, "%s of %s cannot be read, or name a directory", field, directory)
		}
		if !slices.ContainsFunc(documents, isPlugin) {
			i.used[name] = true
			i.markUsed(directory, documents)
			continue
		}
		if field != generatorsField {
			return failed(facts.LayoutUnsupported, "%s uses a plugin in %s", directory, field)
		}
		changes.dropped[entry] = true
		i.leaveOut(directory, name, definition, documents)
	}
	return nil
}

func readDocuments(definition []byte) ([]any, error) {
	documents := []any{}
	decoder := yaml.NewDecoder(bytes.NewReader(definition))
	for {
		var document any
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return documents, nil
		}
		if err != nil {
			return nil, err
		}
		if document == nil {
			continue
		}
		if _, isObject := document.(map[string]any); !isObject {
			return nil, errNotObject
		}
		documents = append(documents, document)
	}
}

func isPlugin(document any) bool {
	fields, _ := document.(map[string]any)
	return fields["apiVersion"] != builtinPlugin
}

func (i *inspection) leaveOut(directory, name string, definition []byte, documents []any) {
	i.record(name, definition)
	for _, file := range i.referenced(directory, documents) {
		i.record(file, i.files.files[file])
	}
}

func (i *inspection) record(name string, content []byte) {
	sum := sha256.Sum256(content)
	i.used[name] = true
	i.leftOut[name] += hex.EncodeToString(sum[:])
}

func (i *inspection) markUsed(directory string, content any) {
	for _, file := range i.referenced(directory, content) {
		i.used[file] = true
	}
}

func (i *inspection) referenced(directory string, content any) []string {
	var found []string
	switch typed := content.(type) {
	case map[string]any:
		for _, child := range typed {
			found = append(found, i.referenced(directory, child)...)
		}
	case []any:
		for _, child := range typed {
			found = append(found, i.referenced(directory, child)...)
		}
	case string:
		_, assigned, _ := strings.Cut(typed, "=")
		for _, candidate := range []string{typed, assigned} {
			file, err := render.Within(directory, candidate)
			if err != nil || file == directory {
				continue
			}
			if i.files.has(file) {
				found = append(found, file)
			} else if i.files.directories[file] {
				found = append(found, i.files.below(file)...)
			}
		}
	}
	return found
}
