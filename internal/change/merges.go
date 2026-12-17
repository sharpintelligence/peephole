package change

import (
	"bytes"
	"path"
	"slices"

	"go.yaml.in/yaml/v3"
)

// HasUnfollowedMerge reports whether a YAML file merges mappings in a way Pins
// does not follow: a merged mapping has a merge key itself, or is an alias for
// something else than a mapping, or the merge key is repeated or written by its
// type. Pins can miss an image there whose name and tag come from two places.
func HasUnfollowedMerge(filePath string, content []byte) bool {
	if extension := path.Ext(filePath); extension != ".yaml" && extension != ".yml" {
		return false
	}
	for decoder := yaml.NewDecoder(bytes.NewReader(content)); ; {
		var document yaml.Node
		if decoder.Decode(&document) != nil {
			return false
		}
		if mergesFurther(&document) {
			return true
		}
	}
}

func mergesFurther(node *yaml.Node) bool {
	merges := mergeValues(node)
	if len(merges) > 1 {
		return true
	}
	for _, merged := range merges {
		sources := []*yaml.Node{merged}
		if merged.Kind == yaml.SequenceNode {
			sources = merged.Content
		}
		if slices.ContainsFunc(sources, func(source *yaml.Node) bool {
			return target(source).Kind != yaml.MappingNode || len(mergeValues(target(source))) > 0
		}) {
			return true
		}
	}
	return slices.ContainsFunc(node.Content, mergesFurther)
}

// mergeValues returns the values of the merge keys of a mapping. One written
// by its type counts twice, because Pins does not follow it at all.
func mergeValues(node *yaml.Node) []*yaml.Node {
	var found []*yaml.Node
	for index := 0; node.Kind == yaml.MappingNode && index < len(node.Content); index += 2 {
		switch key, value := node.Content[index], node.Content[index+1]; {
		case key.Value == mergeKey:
			found = append(found, value)
		case key.ShortTag() == mergeTag:
			found = append(found, value, value)
		}
	}
	return found
}
