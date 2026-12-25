package change

import (
	"bytes"
	"iter"

	"go.yaml.in/yaml/v3"
)

// Scalars returns every key and value of a YAML file that is not a mapping or
// a list, as a parser reads it: without quotes, and with escapes and line
// continuations resolved. It returns nothing for a file that is not YAML.
func Scalars(filePath string, content []byte) []string {
	var found []string
	for document := range readable(filePath, content) {
		found = appendScalars(found, document)
	}
	return found
}

func appendScalars(found []string, node *yaml.Node) []string {
	if node.Kind == yaml.ScalarNode {
		return append(found, node.Value)
	}
	for _, child := range node.Content {
		found = appendScalars(found, child)
	}
	return found
}

// readable yields the documents of a YAML file up to the first one that cannot
// be parsed.
func readable(filePath string, content []byte) iter.Seq[*yaml.Node] {
	return func(yield func(*yaml.Node) bool) {
		if !IsYAML(filePath) {
			return
		}
		for decoder := yaml.NewDecoder(bytes.NewReader(content)); ; {
			var document yaml.Node
			if decoder.Decode(&document) != nil || !yield(&document) {
				return
			}
		}
	}
}
