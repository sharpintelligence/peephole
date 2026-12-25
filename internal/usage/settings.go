package usage

import (
	"bytes"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
)

const imageKey = "image"

// Settings returns the numbers of all lines of a YAML file that can set up
// the new image of an update. Where a mapping has the image under the key
// image, these are the lines of that mapping, such as arguments, environment,
// ports and probes, and what its aliases stand for. Under any other key nobody
// can tell which lines belong to the image, so it is the whole document. The
// lines are for reading: nothing is concluded from them. For an action see
// workflow. For the version of a tool they are the lines of the steps that use
// the action which gets that version, at any commit.
func Settings(file string, content []byte, update facts.Update) []int {
	if !change.IsYAML(file) || !change.LinesAgree(content) {
		return nil
	}
	found := &settings{
		layout: layoutOf(content), image: search{image: facts.Container.Canonical(update.Package)}, taken: map[*yaml.Node]bool{}, lines: map[int]bool{},
	}
	if update.Datasource == facts.GitHubActions || update.Tool != nil {
		named := func(uses string) bool { return uses == update.Package+"@"+update.NewDigest }
		if tool := update.Tool; tool != nil {
			named = func(uses string) bool {
				name, _, pinned := strings.Cut(uses, "@")
				return pinned && strings.EqualFold(name, tool.Action)
			}
		}
		for _, document := range found.documents {
			found.takeWorkflow(document.Content[0], named)
		}
		return found.sorted()
	}
	for _, document := range found.documents {
		found.walk(document)
	}
	known := len(found.lines) > 0
	for _, pin := range change.Pins(file, content) {
		isNew := update.NewVersion != "" && pin.Tag == update.NewVersion || update.NewDigest != "" && pin.Digest == update.NewDigest
		if isNew && !found.lines[pin.Line] && facts.Container.SamePackage(pin.Name, update.Package) {
			known = true
			found.takeDocument(pin.Line)
		}
	}
	if !known {
		found.takeLines(1, found.total)
	}
	return found.sorted()
}

func (s *settings) sorted() []int {
	var lines []int
	for line := range s.lines {
		if line <= s.total {
			lines = append(lines, line)
		}
	}
	slices.Sort(lines)
	return lines
}

// layout knows the last line of each value of a file.
type layout struct {
	documents []*yaml.Node
	last      map[*yaml.Node]int
	total     int
}

// layoutOf reads the documents up to the first that is not YAML.
func layoutOf(content []byte) layout {
	found := layout{last: map[*yaml.Node]int{}, total: strings.Count(string(content), "\n") + 1}
	for decoder := yaml.NewDecoder(bytes.NewReader(content)); ; {
		var document yaml.Node
		if decoder.Decode(&document) != nil {
			break
		}
		found.documents = append(found.documents, &document)
	}
	for index, document := range found.documents {
		last := found.total
		if index+1 < len(found.documents) {
			last = found.documents[index+1].Line - 1
		}
		found.measure(document, last)
	}
	return found
}

// measure notes the last line of each value: the one before whatever follows
// it, so that text over several lines and comments belong to it.
func (l layout) measure(node *yaml.Node, last int) {
	l.last[node] = last
	for index, child := range node.Content {
		end := last
		if index+1 < len(node.Content) {
			end = max(child.Line, node.Content[index+1].Line-1)
		}
		l.measure(child, end)
	}
}

type settings struct {
	layout
	image search
	taken map[*yaml.Node]bool
	lines map[int]bool
}

func (s *settings) walk(node *yaml.Node) {
	if node.Kind == yaml.MappingNode && hasImageKey(node) && s.image.startsImage(node) {
		s.take(node)
	}
	for _, child := range node.Content {
		s.walk(child)
	}
}

func hasImageKey(node *yaml.Node) bool {
	for key := range pairs(node) {
		if key == imageKey {
			return true
		}
	}
	return false
}

func (s *settings) take(node *yaml.Node) {
	if s.taken[node] {
		return
	}
	s.taken[node] = true
	s.takeLines(node.Line, s.last[node])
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

func (s *settings) takeDocument(line int) {
	first := 1
	for _, document := range s.documents {
		if line <= s.last[document] {
			s.takeLines(first, s.last[document])
			return
		}
		first = s.last[document] + 1
	}
}

func (s *settings) takeLines(first, last int) {
	for line := first; line <= last; line++ {
		s.lines[line] = true
	}
}
