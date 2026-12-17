package usage

import (
	"maps"
	"slices"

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

// Keys returns the numbers of the lines with the keys that some lines of a YAML
// file stand under, from the top of the file down to each of them.
func Keys(content []byte, lines []int) []int {
	known := layoutOf(content)
	found := map[int]bool{}
	for _, document := range known.documents {
		for _, line := range lines {
			known.keysAbove(document.Content[0], line, found)
		}
	}
	return slices.Sorted(maps.Keys(found))
}

func (l layout) keysAbove(node *yaml.Node, line int, found map[int]bool) {
	for _, entry := range elements(node) {
		if entry.line > line || l.last[entry.value] < line {
			continue
		}
		if entry.key != "" {
			found[entry.line] = true
		}
		l.keysAbove(entry.value, line, found)
	}
}
