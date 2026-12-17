package action

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	imagePrefix    = "docker://"
	publisherImage = imagePrefix + "ghcr.io/"
	expressionMark = "${{"
	descriptionKey = "description"
	inputsKey      = "inputs"
	outputsKey     = "outputs"
	imagePlace     = "runs/image"
	nullTag        = "!!null"
	falseValue     = "false"
	inputDepth     = 2
	fieldDepth     = 3
	absent         = "(absent)"
	shownLength    = 80
	shownBefore    = 20
)

var (
	pinnedLoad = regexp.MustCompile(`@(?:[0-9a-f]{40}|sha256:[0-9a-f]{64})$`)
	stepUses   = regexp.MustCompile(`^runs/steps/[0-9]+/uses$`)
	pathMarks  = strings.NewReplacer("~", "~0", "/", "~1")

	// startedFiles are the places where a definition names what runs, which can
	// hold the version of the action itself.
	startedFiles = []string{"runs/main", "runs/pre", "runs/post", imagePlace}
)

// value is one value of a definition without anything below it.
type value struct {
	path []string
	tag  string
	text string
}

// definition holds every value of an action.yml by its place in the document.
// What a value means is never asked: two definitions are the same, or they differ.
type definition map[string]value

func readDefinition(name string, content []byte) (definition, bool) {
	documents, ok := change.Documents(name, content)
	if !ok || len(documents) != 1 {
		return nil, false
	}
	found := definition{}
	found.add(documents[0].Root.Content[0], nil)
	_, runs := found["runs/using"]
	return found, runs
}

func (d definition) add(node *yaml.Node, path []string) {
	for index, child := range node.Content {
		switch {
		case node.Kind == yaml.SequenceNode:
			d.add(child, append(slices.Clone(path), strconv.Itoa(index)))
		case index%2 == 1:
			d.add(child, append(slices.Clone(path), node.Content[index-1].Value))
		}
	}
	if len(node.Content) == 0 {
		d[place(path)] = value{path: path, tag: node.Tag, text: node.Value}
	}
}

func place(path []string) string {
	names := make([]string, len(path))
	for index, name := range path {
		names[index] = pathMarks.Replace(name)
	}
	return strings.Join(names, "/")
}

// isDescription goes by the place of a value. A key of this name anywhere else
// can be an input or a variable.
func (v value) isDescription() bool {
	ofAction := len(v.path) == 1 && v.path[0] == descriptionKey
	ofField := len(v.path) == fieldDepth && (v.path[0] == inputsKey || v.path[0] == outputsKey) && v.path[2] == descriptionKey
	return ofAction || ofField
}

func (d definition) inputs() map[string]bool {
	names := map[string]bool{}
	for _, value := range d {
		if len(value.path) >= inputDepth && value.path[0] == inputsKey {
			names[strings.ToLower(value.path[1])] = true
		}
	}
	return names
}

// harmless reports whether a value may belong to a new input: nobody has to set
// the input, and it takes nothing from the workflow by itself.
func (v value) harmless() bool {
	if len(v.path) == inputDepth {
		return v.tag == nullTag
	}
	if len(v.path) != fieldDepth {
		return false
	}
	switch v.path[2] {
	case descriptionKey:
		return true
	case "required":
		return v.text == falseValue
	case "default":
		return !strings.Contains(v.text, expressionMark)
	default:
		return false
	}
}

// compareDefinitions returns the names of new optional inputs, and every other
// difference. If there is one, the new inputs are differences as well.
func compareDefinitions(before, after definition, update facts.Update) (added, differences []string) {
	known := before.inputs()
	for _, name := range slices.Sorted(maps.Keys(merged(before, after))) {
		old, existed := before[name]
		next, exists := after[name]
		ofNewInput := exists && len(next.path) >= inputDepth && next.path[0] == inputsKey && !known[strings.ToLower(next.path[1])]
		switch {
		case existed && exists && old.tag == next.tag && (old.text == next.text || movedWithVersion(name, old.text, next.text, update)):
		case (!existed || old.isDescription()) && (!exists || next.isDescription()) && !ofNewInput:
		case ofNewInput && next.harmless() && !setAlready(next.path[1], update.Uses):
			added = append(added, next.path[1])
		default:
			differences = append(differences, fmt.Sprintf("%s: %s -> %s", name, shown(old, existed, next.text), shown(next, exists, old.text)))
		}
	}
	added = slices.Compact(added)
	if len(differences) > 0 {
		for _, name := range added {
			differences = append(differences, "new input "+name)
		}
		added = nil
	}
	return added, differences
}

func merged(before, after definition) definition {
	all := maps.Clone(before)
	maps.Copy(all, after)
	return all
}

// setAlready finds a workflow that sets an input the old version ignored.
func setAlready(name string, uses []facts.ActionUse) bool {
	return slices.ContainsFunc(uses, func(use facts.ActionUse) bool { return slices.Contains(use.Inputs, strings.ToLower(name)) })
}

// movedWithVersion allows the action to name its own file or image by its
// version. On GitHub's registry the owner of an image is the one of the repository.
func movedWithVersion(name, old, next string, update facts.Update) bool {
	from, to := strings.TrimPrefix(update.OldVersion, "v"), strings.TrimPrefix(update.NewVersion, "v")
	owner, _, _ := strings.Cut(strings.ToLower(update.Package), "/")
	own := !strings.HasPrefix(old, imagePrefix) || strings.HasPrefix(strings.ToLower(old), publisherImage+owner+"/")
	return slices.Contains(startedFiles, name) && own && strings.ReplaceAll(old, from, to) == next
}

// shown quotes a value. A long one is cut to the part where it starts to
// differ from the other.
func shown(found value, exists bool, other string) string {
	if !exists {
		return absent
	}
	characters, others := []rune(found.text), []rune(other)
	if len(characters) <= shownLength {
		return strconv.Quote(found.text)
	}
	start := 0
	for start < min(len(characters), len(others)) && characters[start] == others[start] {
		start++
	}
	start = max(0, start-shownBefore)
	end := min(len(characters), start+shownLength)
	return "…" + strconv.Quote(string(characters[start:end])) + "…"
}

// loads lists the other actions and images a definition runs.
func (d definition) loads() []string {
	var found []string
	for name, value := range d {
		if stepUses.MatchString(name) || name == imagePlace && strings.HasPrefix(value.text, imagePrefix) {
			found = append(found, value.text)
		}
	}
	slices.Sort(found)
	return slices.Compact(found)
}

// builtFrom returns the file an action builds its own image from.
func (d definition) builtFrom() string {
	if image := d[imagePlace].text; !strings.HasPrefix(image, imagePrefix) {
		return image
	}
	return ""
}
