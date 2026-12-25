package change

import (
	"strings"

	"go.yaml.in/yaml/v3"
)

const runsKey = "runs"

// ActionPin is an action that a composite action uses in one of its own steps
// and that moved from one commit to another between two versions of its
// definition. Step counts the steps from zero, and Line the lines of the new
// definition from one. Inputs are the inputs the step sets.
type ActionPin struct {
	Name       string
	OldVersion string
	NewVersion string
	OldDigest  string
	NewDigest  string
	Step       int
	Line       int
	Inputs     []string

	edits []edit
}

// ActionPins reads the steps of an action's definition the way the steps of a
// workflow are read, and returns the pins that moved. A step counts only if
// both versions name the same action by a full commit hash, with a full
// version and nothing else in the comment behind it, and if putting the pin
// into the old line gives the new line exactly. It judges nothing: whatever it
// does not return stays a difference between the two texts.
func ActionPins(before, after []byte) []ActionPin {
	if !LinesAgree(before) || !LinesAgree(after) {
		return nil
	}
	old, oldOK := actionSteps(before)
	next, nextOK := actionSteps(after)
	if !oldOK || !nextOK || len(old) != len(next) {
		return nil
	}
	oldLines, nextLines := strings.Split(string(before), lineBreak), strings.Split(string(after), lineBreak)
	var pins []ActionPin
	for index, from := range old {
		to := next[index]
		if from.value == nil || to.value == nil || lineOf(from.value, oldLines) == lineOf(to.value, nextLines) {
			continue
		}
		found, problem := movedAction(from, to, oldLines, nextLines)
		if problem != "" {
			continue
		}
		patched := strings.Split(substitute(string(before), []pin{found}), lineBreak)
		if lineOf(from.value, patched) != lineOf(to.value, nextLines) {
			continue
		}
		pins = append(pins, ActionPin{
			Name: found.name, OldVersion: found.before.version, NewVersion: found.after.version, OldDigest: found.before.digest, NewDigest: found.after.digest,
			Step: index, Line: found.use.Line, Inputs: found.use.Inputs, edits: found.edits,
		})
	}
	return pins
}

// WithActionPins returns the old definition with the given pins of ActionPins
// put in. Comparing the result with the new definition shows everything that
// differs apart from these pins.
func WithActionPins(before []byte, pins []ActionPin) []byte {
	moved := make([]pin, len(pins))
	for index, found := range pins {
		moved[index] = pin{edits: found.edits}
	}
	return []byte(substitute(string(before), moved))
}

// actionSteps returns one place for each step of a definition. A step that
// uses nothing has no value.
func actionSteps(content []byte) ([]place, bool) {
	documents, ok := parseYAML(content)
	if !ok || len(documents) != 1 || !writtenOut(documents[0]) || documents[0].Content[0].Kind != yaml.MappingNode {
		return nil, false
	}
	runs := entries(documents[0].Content[0])[runsKey]
	if runs == nil || runs.Kind != yaml.MappingNode {
		return nil, false
	}
	steps := entries(runs)[stepsKey]
	if steps == nil || steps.Kind != yaml.SequenceNode {
		return nil, false
	}
	places := make([]place, len(steps.Content))
	for index, step := range steps.Content {
		if step.Kind != yaml.MappingNode {
			continue
		}
		fields := entries(step)
		if uses := fields[usesKey]; uses != nil {
			places[index] = place{value: uses, owner: fields}
		}
	}
	return places, true
}
