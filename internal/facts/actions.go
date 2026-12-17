package facts

import (
	"fmt"
	"strings"
)

// ActionUse is one place of a workflow that uses an action or a reusable
// workflow. Inputs are the ones it sets, and Outputs those that are read.
type ActionUse struct {
	Path    string   `json:"path"`
	Line    int      `json:"line"`
	Inputs  []string `json:"inputs,omitempty"`
	Outputs []string `json:"outputs,omitempty"`
}

// Place names where the use stands.
func (u ActionUse) Place() string {
	return fmt.Sprintf("%s:%d", u.Path, u.Line)
}

// ActionChange is what the repository of an action says about the commit that
// runs today and the pinned one.
//
// Branch is a branch there that contains the pinned commit, and empty if none
// was found; NotFoundOn then says where peephole looked. ReplacedCommit is what
// the tag of the old version points to. Unreadable says why the definitions
// cannot be compared, and the fields after it then mean nothing. Broken lists
// what the workflows use and the new version no longer offers, and Reaches what
// other code, token or permission it has and the old version did not. Loads is
// the other code the new version runs, and Movable the part of it that is
// not pinned to its content.
type ActionChange struct {
	Branch         string             `json:"branch,omitempty"`
	NotFoundOn     string             `json:"not_found_on,omitempty"`
	ReplacedCommit string             `json:"replaced_commit,omitempty"`
	Unreadable     string             `json:"unreadable,omitempty"`
	Broken         []string           `json:"broken,omitempty"`
	Reaches        []string           `json:"reaches,omitempty"`
	Loads          []string           `json:"loads,omitempty"`
	Movable        []string           `json:"movable,omitempty"`
	Differences    []ActionDifference `json:"differences,omitempty"`
}

// ActionDifferenceKind says what differs between two versions of an action.
type ActionDifferenceKind string

// Kinds of difference. None of them refuses an update; a reviewer reads them.
const (
	InputsAdded      ActionDifferenceKind = "inputs-added"
	InputsRemoved    ActionDifferenceKind = "inputs-removed"
	DefaultsChanged  ActionDifferenceKind = "defaults-changed"
	RuntimeChanged   ActionDifferenceKind = "runtime-changed"
	ScriptsChanged   ActionDifferenceKind = "scripts-changed"
	PermissionsNamed ActionDifferenceKind = "permissions-named"
	FilesChanged     ActionDifferenceKind = "files-changed"
)

var actionSentences = map[ActionDifferenceKind]string{
	InputsAdded:      "%d inputs are new",
	InputsRemoved:    "%d inputs are gone, and none of them is set here",
	DefaultsChanged:  "%d inputs that are not set everywhere here have another default (input: old..new)",
	RuntimeChanged:   "what runs it changed (%d: old..new)",
	ScriptsChanged:   "%d parts of what it starts changed in its definition",
	PermissionsNamed: "its documentation names %d permissions that it did not name before",
	FilesChanged:     "%d files of its repository differ",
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
