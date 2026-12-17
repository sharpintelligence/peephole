package usage

import (
	"bytes"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// Settings returns the numbers of all lines of a YAML file that belong to a
// container with the image, such as its arguments, environment, ports and
// probes, and of what their aliases stand for. Where the image has a mapping
// of its own, as in chart values, the container is the mapping around it. The
// lines are for reading: nothing is concluded from them.
func Settings(file string, content []byte, image string) []int {
	if extension := path.Ext(file); extension != ".yaml" && extension != ".yml" {
		return nil
	}
	found := &settings{
		image: search{image: facts.Container.Canonical(image)}, last: map[*yaml.Node]int{}, taken: map[*yaml.Node]bool{}, lines: map[int]bool{},
	}
	total := strings.Count(string(content), "\n") + 1
	documents := readable(content)
	for index, document := range documents {
		last := total
		if index+1 < len(documents) {
			last = documents[index+1].Line - 1
		}
		found.measure(document, last)
		found.walk(document)
	}
	var lines []int
	for line := range found.lines {
		if line <= total {
			lines = append(lines, line)
		}
	}
	slices.Sort(lines)
	return lines
}

// readable returns the documents up to the first that is not YAML.
func readable(content []byte) []*yaml.Node {
	var documents []*yaml.Node
	for decoder := yaml.NewDecoder(bytes.NewReader(content)); ; {
		var document yaml.Node
		if decoder.Decode(&document) != nil {
			return documents
		}
		documents = append(documents, &document)
	}
}

type settings struct {
	image search
	last  map[*yaml.Node]int
	taken map[*yaml.Node]bool
	lines map[int]bool
}

// measure notes the last line of each value: the one before whatever follows
// it, so that text over several lines and comments belong to it.
func (s *settings) measure(node *yaml.Node, last int) {
	s.last[node] = last
	for index, child := range node.Content {
		end := last
		if index+1 < len(node.Content) {
			end = max(child.Line, node.Content[index+1].Line-1)
		}
		s.measure(child, end)
	}
}

func (s *settings) walk(node *yaml.Node) {
	if node.Kind == yaml.MappingNode && s.image.startsImage(node) {
		s.take(node)
	}
	for _, child := range node.Content {
		s.walk(child)
	}
}

func (s *settings) take(node *yaml.Node) {
	if s.taken[node] {
		return
	}
	s.taken[node] = true
	for line := node.Line; line <= s.last[node]; line++ {
		s.lines[line] = true
	}
	s.takeAliases(node)
}

func (s *settings) takeAliases(node *yaml.Node) {
	if node.Kind == yaml.AliasNode {
		s.take(node.Alias)
	}
	for _, child := range node.Content {
		s.takeAliases(child)
	}
}
