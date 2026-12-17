package change

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Pin is an image with a tag or digest, as a file names it. Line counts from one,
// and is zero if it is not known.
type Pin struct {
	Name   string
	Tag    string
	Digest string
	Line   int
}

// The character in front keeps the end of a longer name from being read as a
// name. A scheme such as docker:// may stand there.
var writtenImage = regexp.MustCompile(`(?:^|[^A-Za-z0-9_./-]|://)(` + namePattern + `)(?::(` + tagPattern + `))?(?:@(` + digestPattern + `))?`)

// Pins finds every image in a text that is written with its tag or digest in
// one piece, and in YAML also images whose name, tag and digest are separate
// values of one mapping. It is meant for looking things up: it also returns
// things that only look like images, and every way to read a mapping that can
// be read in several.
func Pins(filePath string, content []byte) []Pin {
	var found []Pin
	number := 0
	for line := range strings.SplitSeq(string(content), lineBreak) {
		number++
		for _, match := range writtenImage.FindAllStringSubmatch(line, -1) {
			if match[2] != "" || match[3] != "" {
				found = append(found, Pin{Name: match[1], Tag: match[2], Digest: match[3], Line: number})
			}
		}
	}
	if extension := path.Ext(filePath); extension != ".yaml" && extension != ".yml" {
		return found
	}
	agree := LinesAgree(content)
	for decoder := yaml.NewDecoder(bytes.NewReader(content)); ; {
		var document yaml.Node
		if decoder.Decode(&document) != nil {
			return found
		}
		for _, pin := range splitPins(&document) {
			if !agree {
				pin.Line = 0
			}
			found = append(found, pin)
		}
	}
}

func splitPins(node *yaml.Node) []Pin {
	var found []Pin
	if node.Kind == yaml.MappingNode {
		for _, reading := range partsOf(everyEntry(node)).everyReading() {
			if imageName.MatchString(reading.Name) {
				reading.Line = node.Line
				found = append(found, reading)
			}
		}
	}
	for _, child := range node.Content {
		found = append(found, splitPins(child)...)
	}
	return slices.Clip(found)
}

// everyEntry follows aliases and merge keys. Updates are not read from mappings
// that have them, but old pins are found there. Mappings merged into a merged
// one are not followed, so one that contains itself ends.
func everyEntry(mapping *yaml.Node) map[string]*yaml.Node {
	own := entries(mapping)
	values := map[string]*yaml.Node{}
	for _, merged := range mergedInto(own) {
		for key, value := range entries(merged) {
			if _, known := values[key]; !known {
				values[key] = target(value)
			}
		}
	}
	for key, value := range own {
		values[key] = target(value)
	}
	return values
}

func mergedInto(values map[string]*yaml.Node) []*yaml.Node {
	value := values[mergeKey]
	if value == nil {
		return nil
	}
	sources := []*yaml.Node{value}
	if value.Kind == yaml.SequenceNode {
		sources = value.Content
	}
	var found []*yaml.Node
	for _, source := range sources {
		if merged := target(source); merged.Kind == yaml.MappingNode {
			found = append(found, merged)
		}
	}
	return found
}

func target(node *yaml.Node) *yaml.Node {
	if node.Kind == yaml.AliasNode {
		return node.Alias
	}
	return node
}
