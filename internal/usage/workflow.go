package usage

import (
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	jobsKey  = "jobs"
	stepsKey = "steps"
	usesKey  = "uses"
)

// takeWorkflow takes every step that uses an action, with what applies to it:
// its job without the other steps, and all of the workflow but its other jobs.
// It takes nothing if no step uses the action.
func (s *settings) takeWorkflow(workflow *yaml.Node, action string) {
	uses := func(step *yaml.Node) bool {
		value := valueOf(step, usesKey)
		return value != nil && value.Value == action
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
	known := surroundings{layout: layoutOf(content), text: strings.Split(string(content), "\n"), found: map[int]bool{}}
	for before := -1; before < len(known.found); {
		before = len(known.found)
		for _, document := range known.documents {
			for _, line := range lines {
				known.above(document.Content[0], line)
			}
		}
		lines = slices.Sorted(maps.Keys(known.found))
	}
	return lines
}

type surroundings struct {
	layout
	text  []string
	found map[int]bool
}

func (s surroundings) above(node *yaml.Node, line int) {
	entries := elements(node)
	if node.Kind == yaml.SequenceNode {
		for index := range entries {
			entries[index].line = s.dashOf(entries[index].value)
		}
	}
	for index, entry := range entries {
		start, value, last := entry.line, entry.value, s.last[entry.value]
		if start > line || last < line || index+1 < len(entries) && entries[index+1].line <= line {
			continue
		}
		s.found[start] = true
		switch {
		case value.Style&(yaml.FlowStyle|yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0:
			for number := start; number <= last; number++ {
				s.found[number] = true
			}
		case value.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
			s.found[s.firstText(value.Line+1)] = true
		case value.Kind == yaml.ScalarNode && line > value.Line:
			s.found[value.Line] = true
		default:
			s.above(value, line)
		}
	}
}

// dashOf finds the dash of a list item, which can stand alone on a line before it.
func (s surroundings) dashOf(item *yaml.Node) int {
	line := item.Line
	for line > 1 {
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
