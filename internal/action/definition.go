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
	runtimePlace   = "runs/using"
	nullTag        = "!!null"
	falseValue     = "false"
	inputDepth     = 2
	fieldDepth     = 3
	absent         = "(absent)"
	shownLength    = 80
	shownBefore    = 20
)

var (
	pinnedLoad  = regexp.MustCompile(`@(?:[0-9a-f]{40}|sha256:[0-9a-f]{64})$`)
	nodeRuntime = regexp.MustCompile(`^node[0-9]+$`)
	plainName   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	stepUses    = regexp.MustCompile(`^runs/steps/[0-9]+/uses$`)
	pathMarks   = strings.NewReplacer("~", "~0", "/", "~1")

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
	_, runs := found[runtimePlace]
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

// declared returns the names of the inputs or outputs, as they are written.
func (d definition) declared(kind string) map[string]bool {
	names := map[string]bool{}
	for _, value := range d {
		if len(value.path) >= inputDepth && value.path[0] == kind {
			names[value.path[1]] = true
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

// newInputs returns the new inputs that change nothing for who does not set
// them. Only a program is free to ignore an input: the steps of a composite
// action and the arguments of an image may already read it. An action that
// another one pins inside has none, because nobody knows what that one sets,
// also if a workflow names it as well.
func newInputs(before, after definition, update facts.Update) []string {
	if update.RunInside() || !nodeRuntime.MatchString(after[runtimePlace].text) {
		return nil
	}
	old, next := before.declared(inputsKey), after.declared(inputsKey)
	taken := map[string]int{}
	for name := range next {
		taken[variable(name)]++
	}
	for _, use := range update.Uses {
		for _, name := range use.Inputs {
			taken[variable(name)]++
		}
	}
	maps.DeleteFunc(next, func(name string, _ bool) bool {
		return old[name] || !plainName.MatchString(name) || taken[variable(name)] > 1
	})
	for _, value := range after {
		if len(value.path) >= inputDepth && value.path[0] == inputsKey && !value.harmless() {
			delete(next, value.path[1])
		}
	}
	return slices.Sorted(maps.Keys(next))
}

// variable is the name under which a runner hands an input to a program. Two
// inputs with the same one overwrite each other.
func variable(name string) string {
	return strings.ReplaceAll(strings.ToUpper(name), " ", "_")
}

// compareDefinitions returns the names of new inputs that change nothing, and
// every other difference. If there is one, these inputs are differences as well.
func compareDefinitions(before, after definition, update facts.Update) (added, differences []string) {
	added = newInputs(before, after, update)
	for _, kind := range []string{inputsKey, outputsKey} {
		old, next := before.declared(kind), after.declared(kind)
		for _, name := range missingFrom(next, old) {
			differences = append(differences, kind+"/"+name+" is gone")
		}
		for _, name := range missingFrom(old, next) {
			if kind != inputsKey || !slices.Contains(added, name) {
				differences = append(differences, kind+"/"+name+" is new")
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(merged(before, after))) {
		old, existed := before[name]
		next, exists := after[name]
		same := existed && exists && old.tag == next.tag && (old.text == next.text || movedWithVersion(name, old.text, next.text, update))
		described := (!existed || old.isDescription()) && (!exists || next.isDescription())
		accepted := exists && len(next.path) >= inputDepth && next.path[0] == inputsKey && slices.Contains(added, next.path[1])
		if !same && !described && !accepted {
			differences = append(differences, fmt.Sprintf("%s: %s -> %s", name, shown(old, existed, next.text), shown(next, exists, old.text)))
		}
	}
	if len(differences) > 0 {
		for _, name := range added {
			differences = append(differences, "new input "+name)
		}
		added = nil
	}
	return added, differences
}

func missingFrom(names, wanted map[string]bool) []string {
	return slices.DeleteFunc(slices.Sorted(maps.Keys(wanted)), func(name string) bool { return names[name] })
}

func merged(before, after definition) definition {
	all := maps.Clone(before)
	maps.Copy(all, after)
	return all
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

// builtFrom returns the file an action builds its own image from. An image in
// another spelling of docker:// is returned too, and is no file.
func (d definition) builtFrom() string {
	if image := d[imagePlace].text; !strings.HasPrefix(image, imagePrefix) {
		return image
	}
	return ""
}
