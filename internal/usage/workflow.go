package usage

import (
	"maps"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/change"
)

const (
	jobsKey  = "jobs"
	stepsKey = "steps"
	usesKey  = "uses"
)

// takeWorkflow takes every step that uses an action, with what applies to it:
// its job without the other steps, and all of the workflow but its other jobs.
// It takes nothing if no step uses the action. Named says whether the value of
// a "uses" is that action.
func (s *settings) takeWorkflow(workflow *yaml.Node, named func(uses string) bool) {
	uses := func(step *yaml.Node) bool {
		value := valueOf(step, usesKey)
		return value != nil && named(value.Value)
	}
	found := false
	for _, job := range elements(valueOf(workflow, jobsKey)) {
		steps := slices.DeleteFunc(elements(valueOf(job.value, stepsKey)), func(step element) bool { return !uses(step.value) })
		if len(steps) == 0 {
			continue
		}
		found = true
		s.lines[job.line] = true
		s.takeAllBut(job.value, stepsKey)
		for _, step := range steps {
			s.take(step.value)
		}
	}
	if found {
		s.takeAllBut(workflow, jobsKey)
	}
}

// takeAllBut takes the lines of a mapping. Of one entry it takes only the key.
func (s *settings) takeAllBut(mapping *yaml.Node, left string) {
	for _, entry := range elements(mapping) {
		s.lines[entry.line] = true
		if entry.key != left {
			s.takeLines(entry.line, s.last[entry.value])
		}
	}
}

// element is an entry of a mapping or an item of a sequence. Line is where it starts.
type element struct {
	key   string
	line  int
	value *yaml.Node
}

func elements(node *yaml.Node) []element {
	var found []element
	if node == nil {
		return nil
	}
	for index, child := range node.Content {
		switch {
		case node.Kind == yaml.SequenceNode:
			found = append(found, element{line: child.Line, value: child})
		case index%2 == 1:
			key := node.Content[index-1]
			found = append(found, element{key: key.Value, line: key.Line, value: child})
		}
	}
	return found
}

func valueOf(mapping *yaml.Node, key string) *yaml.Node {
	for _, entry := range elements(mapping) {
		if entry.key == key {
			return entry.value
		}
	}
	return nil
}

// Keys returns the numbers of the lines that some lines of a YAML file need to
// keep their place when nothing else is shown: every key and every start of a
// list item they stand under. Text in quotes and lists in brackets that go on
// over several lines come whole, and other text with its first line, which
// sets the indentation of a block. A line that is added can need others in turn.
func Keys(content []byte, lines []int) []int {
	keys, _ := keysWithSteps(content, lines)
	return keys
}

// keysWithSteps also counts the values and lines that were looked at.
func keysWithSteps(content []byte, lines []int) (keys []int, steps int) {
	if !change.LinesAgree(content) {
		return nil, 0
	}
	known := surroundings{layout: layoutOf(content), text: strings.Split(string(content), "\n"), parts: map[*yaml.Node][]element{}, whole: map[*yaml.Node]bool{}, found: map[int]bool{}, steps: &steps}
	for done := map[int]bool{}; len(lines) > 0; {
		for _, line := range lines {
			done[line] = true
			for _, document := range known.documents {
				known.above(document.Content[0], line)
			}
		}
		lines = slices.DeleteFunc(slices.Collect(maps.Keys(known.found)), func(line int) bool { return done[line] })
	}
	return slices.Sorted(maps.Keys(known.found)), steps
}

// surroundings remembers the parts of each value, so that the time grows with
// the size of a file and not with its square.
type surroundings struct {
	layout
	text  []string
	parts map[*yaml.Node][]element
	whole map[*yaml.Node]bool
	found map[int]bool
	steps *int
}

func (s surroundings) partsOf(node *yaml.Node) []element {
	parts, known := s.parts[node]
	if known {
		return parts
	}
	parts = elements(node)
	*s.steps += len(parts)
	if node.Kind == yaml.SequenceNode {
		for index := range parts {
			parts[index].line = s.dashOf(parts[index].value)
		}
	}
	s.parts[node] = parts
	return parts
}

func (s surroundings) above(node *yaml.Node, line int) {
	*s.steps++
	parts := s.partsOf(node)
	after := sort.Search(len(parts), func(index int) bool { return parts[index].line > line })
	if after == 0 || s.last[parts[after-1].value] < line {
		return
	}
	start, value := parts[after-1].line, parts[after-1].value
	s.found[start] = true
	switch {
	case value.Style&(yaml.FlowStyle|yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0:
		for number := start; !s.whole[value] && number <= s.last[value]; number++ {
			s.found[number] = true
			*s.steps++
		}
		s.whole[value] = true
	case value.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
		s.found[s.firstText(value.Line+1)] = true
	case value.Kind == yaml.ScalarNode && line > value.Line:
		s.found[value.Line] = true
	default:
		s.above(value, line)
	}
}

// dashOf finds the dash of a list item, which can stand alone on a line before it.
func (s surroundings) dashOf(item *yaml.Node) int {
	line := min(item.Line, len(s.text))
	for line > 1 {
		*s.steps++
		characters := []rune(s.text[line-1])
		if strings.HasPrefix(strings.TrimSpace(string(characters[:min(len(characters), item.Column-1)])), "-") {
			break
		}
		line--
	}
	return line
}

func (s surroundings) firstText(line int) int {
	for line < len(s.text) && strings.TrimSpace(s.text[line-1]) == "" {
		line++
	}
	return min(line, len(s.text))
}
