package change

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Pin is an image with a tag or digest, as a file names it. Line counts from one.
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
// things that only look like images.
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
	for decoder := yaml.NewDecoder(bytes.NewReader(content)); ; {
		var document yaml.Node
		if decoder.Decode(&document) != nil {
			return found
		}
		found = append(found, splitPins(&document)...)
	}
}

func splitPins(node *yaml.Node) []Pin {
	var found []Pin
	if node.Kind == yaml.MappingNode {
		values := entries(node)
		for _, place := range splitImages {
			pin := partsOf(values, place.pins)
			if pin.version == "" && pin.digest == "" {
				continue
			}
			for _, key := range place.names {
				name := text(values, key)
				if registry := text(values, registryKey); registry != "" && name != "" {
					name = registry + "/" + name
				}
				if imageName.MatchString(name) {
					found = append(found, Pin{Name: name, Tag: pin.version, Digest: pin.digest, Line: node.Line})
				}
			}
		}
	}
	for _, child := range node.Content {
		found = append(found, splitPins(child)...)
	}
	return slices.Clip(found)
}
