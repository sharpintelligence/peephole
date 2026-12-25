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
	defaultKey     = "default"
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

	tokenDefault = expressionMark + " github.token }}"
)

var (
	pinnedLoad  = regexp.MustCompile(`@(?:[0-9a-f]{40}|sha256:[0-9a-f]{64})$`)
	nodeRuntime = regexp.MustCompile(`^node[0-9]+$`)
	plainName   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	stepUses    = regexp.MustCompile(`^runs/steps/[0-9]+/uses$`)
	pathMarks   = strings.NewReplacer("~", "~0", "/", "~1")

	// tokenOrNothing are the defaults that count as no more than tokenDefault:
	// a runner makes the token of each, or an empty text. They are compared
	// letter by letter, and a workflow of this repository has a runner compute
	// each of them. A text that says the same in another way is not on the list.
	tokenOrNothing = []string{
		expressionMark + " github.server_url == 'https://github.com' && github.token || '' }}",
		expressionMark + " github.server_url != 'https://github.com' && github.token || '' }}",
	}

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

// evaluated reports whether a runner computes the value, from what it knows
// about the workflow and its token.
func (v value) evaluated() bool {
	return strings.Contains(v.text, expressionMark)
}

// noMoreThan reports whether a default hands a program nothing that the old
// one did not. Two defaults of one step are computed from the same things, so
// the same text is the same value. Apart from that, only a listed text counts,
// and only against the one text it is listed for.
func noMoreThan(old, next value) bool {
	narrowed := old.text == tokenDefault && slices.Contains(tokenOrNothing, next.text)
	return old.tag == next.tag && (old.text == next.text || narrowed)
}

// narrowedDefaults returns the inputs of both versions whose default changed
// to no more than it was. Whoever sets such an input notices nothing, and
// everybody else gets the earlier value or an empty one. It asks for a program
// before and after, a known use and unmistakable names, as for a new input.
func narrowedDefaults(before, after definition, update facts.Update) []string {
	program := nodeRuntime.MatchString(before[runtimePlace].text) && nodeRuntime.MatchString(after[runtimePlace].text)
	if update.RunInside() || len(update.Uses) == 0 || !program {
		return nil
	}
	kept := after.unmistakable()
	var names []string
	for name := range before.unmistakable() {
		at := defaultPlace(name)
		old, existed := before[at]
		next, exists := after[at]
		if kept[name] && existed && exists && old.text != next.text && noMoreThan(old, next) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func defaultPlace(input string) string {
	return place([]string{inputsKey, input, defaultKey})
}

// unmistakable returns the inputs of which it is known what a program gets:
// the name is plain, and no other input has its variable.
func (d definition) unmistakable() map[string]bool {
	names := d.declared(inputsKey)
	sharing := map[string]int{}
	for name := range names {
		sharing[variable(name)]++
	}
	maps.DeleteFunc(names, func(name string, _ bool) bool {
		return !plainName.MatchString(name) || sharing[variable(name)] > 1
	})
	return names
}

// received returns the defaults that the old version was handed for certain:
// those of unmistakable inputs that the new version still declares and that no
// use sets. Without a known use there is none.
func received(before, after definition, update facts.Update) []value {
	if len(update.Uses) == 0 {
		return nil
	}
	set := map[string]bool{}
	for _, use := range update.Uses {
		for _, name := range use.Inputs {
			set[variable(name)] = true
		}
	}
	kept := after.declared(inputsKey)
	var found []value
	for name := range before.unmistakable() {
		if old, given := before[defaultPlace(name)]; given && kept[name] && !set[variable(name)] {
			found = append(found, old)
		}
	}
	return found
}

// harmless reports whether a value may belong to a new input: nobody has to set
// the input, and it takes nothing from the workflow that the old version was
// not handed already.
func (v value) harmless(received []value) bool {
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
	case defaultKey:
		return !v.evaluated() || slices.ContainsFunc(received, func(old value) bool { return noMoreThan(old, v) })
	default:
		return false
	}
}

// newInputs returns the new inputs that change nothing for who does not set
// them, and apart from them those whose default a runner computes: each of
// these repeats what the old version was handed. Only a program is free to
// ignore an input: the steps of a composite action and the arguments of an
// image may already read it. An action that another one pins inside has none,
// because nobody knows what that one sets, also if a workflow names it as well.
func newInputs(before, after definition, update facts.Update) (added, repeating []string) {
	if update.RunInside() || !nodeRuntime.MatchString(after[runtimePlace].text) {
		return nil, nil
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
	handed := received(before, after, update)
	for _, value := range after {
		if len(value.path) >= inputDepth && value.path[0] == inputsKey && !value.harmless(handed) {
			delete(next, value.path[1])
		}
	}
	for _, name := range slices.Sorted(maps.Keys(next)) {
		if after[defaultPlace(name)].evaluated() {
			repeating = append(repeating, name)
		} else {
			added = append(added, name)
		}
	}
	return added, repeating
}

// variable is the name under which a runner hands an input to a program. Two
// inputs with the same one overwrite each other.
func variable(name string) string {
	return strings.ReplaceAll(strings.ToUpper(name), " ", "_")
}

// comparison is what two definitions differ in. Added and repeating name the
// new inputs that change nothing, and narrowed the inputs whose default became
// no more than it was. If anything else differs, they are differences as well.
type comparison struct {
	added       []string
	repeating   []string
	narrowed    []string
	differences []string
}

func compareDefinitions(before, after definition, update facts.Update) comparison {
	var found comparison
	found.added, found.repeating = newInputs(before, after, update)
	accepted := slices.Sorted(slices.Values(slices.Concat(found.added, found.repeating)))
	for _, kind := range []string{inputsKey, outputsKey} {
		old, next := before.declared(kind), after.declared(kind)
		for _, name := range missingFrom(next, old) {
			found.differences = append(found.differences, kind+"/"+name+" is gone")
		}
		for _, name := range missingFrom(old, next) {
			if kind != inputsKey || !slices.Contains(accepted, name) {
				found.differences = append(found.differences, kind+"/"+name+" is new")
			}
		}
	}
	found.narrowed = narrowedDefaults(before, after, update)
	narrowedAt := map[string]bool{}
	for _, name := range found.narrowed {
		narrowedAt[defaultPlace(name)] = true
	}
	var withheld []string
	for _, name := range slices.Sorted(maps.Keys(merged(before, after))) {
		old, existed := before[name]
		next, exists := after[name]
		same := existed && exists && old.tag == next.tag && (old.text == next.text || movedWithVersion(name, old.text, next.text, update))
		described := (!existed || old.isDescription()) && (!exists || next.isDescription())
		ofNewInput := exists && len(next.path) >= inputDepth && next.path[0] == inputsKey && slices.Contains(accepted, next.path[1])
		line := fmt.Sprintf("%s: %s -> %s", name, shown(old, existed, next.text), shown(next, exists, old.text))
		switch {
		case same || described:
		case narrowedAt[name], ofNewInput && next.evaluated():
			withheld = append(withheld, line)
		case !ofNewInput:
			found.differences = append(found.differences, line)
		}
	}
	if len(found.differences) == 0 {
		return found
	}
	for _, name := range accepted {
		found.differences = append(found.differences, "new input "+name)
	}
	return comparison{differences: append(found.differences, withheld...)}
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
