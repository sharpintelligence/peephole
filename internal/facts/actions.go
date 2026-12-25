package facts

import (
	"fmt"
	"strings"
)

// ActionUse is one place of a workflow that uses an action, with the inputs it sets.
type ActionUse struct {
	Path   string   `json:"path"`
	Line   int      `json:"line"`
	Inputs []string `json:"inputs,omitempty"`
}

// Place names where the use stands.
func (u ActionUse) Place() string {
	return fmt.Sprintf("%s:%d", u.Path, u.Line)
}

// InnerUse is the step of a composite action that pins another action. Action
// is the action around it as the change names it, and Commit the new commit of
// that action, whose definition has the step. Step counts its steps from zero,
// Line the lines of that definition from one, and Inputs are what the step sets.
type InnerUse struct {
	Action string   `json:"action"`
	Commit string   `json:"commit"`
	Step   int      `json:"step"`
	Line   int      `json:"line"`
	Inputs []string `json:"inputs,omitempty"`
}

// Place names where the step stands.
func (u InnerUse) Place() string {
	return fmt.Sprintf("step %d of %s", u.Step+1, u.Action)
}

// RunInside reports whether a step of an updated action runs the action of
// this update, whether or not a file of the repository names it as well.
func (u Update) RunInside() bool {
	return u.Inside != nil || len(u.AlsoInside) > 0
}

// NamedByChange returns the updates that the files of the repository name,
// without the actions that only another action pins inside.
func NamedByChange(updates []Update) []Update {
	var named []Update
	for _, update := range updates {
		if update.Inside == nil {
			named = append(named, update)
		}
	}
	return named
}

// ActionChange is what the repository of an action says about the commit that
// runs today and the pinned one.
//
// Branch is a branch there that contains the pinned commit, and empty if none
// was found; NotFoundOn then says where peephole looked. ReplacedCommit is what
// the tag of the old version points to. Unreadable says why the definitions
// cannot be compared, and Differs lists every difference between them that
// code cannot judge. Loads is the other code the new version names, and
// Movable the part of it that is not pinned to its content.
type ActionChange struct {
	Branch         string             `json:"branch,omitempty"`
	NotFoundOn     string             `json:"not_found_on,omitempty"`
	ReplacedCommit string             `json:"replaced_commit,omitempty"`
	Unreadable     string             `json:"unreadable,omitempty"`
	Differs        []string           `json:"differs,omitempty"`
	Loads          []string           `json:"loads,omitempty"`
	Movable        []string           `json:"movable,omitempty"`
	Differences    []ActionDifference `json:"differences,omitempty"`
}

// ActionDifferenceKind says what a reviewer should know about a new version.
type ActionDifferenceKind string

// Kinds of difference that refuse nothing.
const (
	InputsAdded          ActionDifferenceKind = "inputs-added"
	InputsRepeatDefaults ActionDifferenceKind = "inputs-repeat-defaults"
	DefaultsNarrowed     ActionDifferenceKind = "defaults-narrowed"
	PermissionsNamed     ActionDifferenceKind = "permissions-named"
	ActionFilesChanged   ActionDifferenceKind = "files-changed"
)

var actionSentences = map[ActionDifferenceKind]string{
	InputsAdded:          "%d inputs are new, and none has to be set",
	InputsRepeatDefaults: "%d new inputs default to what another input was handed before, or to nothing",
	DefaultsNarrowed:     "%d inputs default to what they did before, or to nothing",
	PermissionsNamed:     "its documentation names %d permissions that it did not name before",
	ActionFilesChanged:   "%d files of its repository differ",
}

// ActionDifference is one difference. Names come from the repository of the
// action and can be fewer than Total.
type ActionDifference struct {
	Kind  ActionDifferenceKind `json:"kind"`
	Names []string             `json:"names"`
	Total int                  `json:"total"`
}

// Sentence describes the difference without any name from the repository.
func (d ActionDifference) Sentence() string {
	return fmt.Sprintf(actionSentences[d.Kind], d.Total)
}

// ActionRepository returns the repository of an action, whose name can go on
// with a path inside it.
func ActionRepository(name string) string {
	const ownerAndName = 2
	parts := strings.SplitN(name, pathSeparator, ownerAndName+1)
	return strings.Join(parts[:min(len(parts), ownerAndName)], pathSeparator)
}

// ActionPath returns the path of an action inside its repository.
func ActionPath(name string) string {
	return strings.TrimPrefix(strings.TrimPrefix(name, ActionRepository(name)), pathSeparator)
}
