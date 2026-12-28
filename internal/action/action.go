// Package action establishes what an update of a GitHub Action changes.
//
// It never runs anything. It compares the definition of the action at both
// commits without asking what a difference means, looks for the branch of the
// commit, and looks the action up in GitHub's advisory database. A pin that a
// composite action moves in one of its own steps is no difference if the change
// has an update for exactly that pin, which is then checked like any other.
package action

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	enricherName   = "definition of an action"
	maxBranches    = 30
	maxRemembered  = 50
	namesShown     = 60
	maxInnerPins   = 10
	compositeUsing = "composite"
	attributesFile = ".gitattributes"

	notPublic      = "its repository is not public, or has another name now"
	noDefinition   = "there is no action.yml at one of the two commits"
	twoDefinitions = "there is an action.yml and an action.yaml, so it is not clear which one counts"
	notValid       = "its action.yml is not one valid YAML document that says what it runs, without anchors, aliases and repeated keys"
	notAFile       = "%s is not a file"
	otherArchive   = "%s changes what a runner downloads, so its files are not those of the commit"
	tooManyFiles   = "its repository has too many files to list them"
	onlyDefault    = "the default branch"
	onAllBranches  = "the default branch and %d release branches"
	onSomeBranches = "the default branch and %d of %d release branches"
)

var (
	definitions = []string{"action.yml", "action.yaml"}

	// releaseBranch finds the branches that projects keep for older versions. A
	// branch with a proposal is none, even if it is in the same repository.
	releaseBranch  = regexp.MustCompile(`(?i)^(?:(?:releases?|stable|support)(?:[-/]|$))?(?:v?[0-9]+(?:\.(?:[0-9]+|x))*(?:-x)?)?$`)
	changesArchive = regexp.MustCompile(`export-(?:ignore|subst)`)
	// namedPermission finds a permission of a workflow's token in any text.
	namedPermission = regexp.MustCompile(`\b(actions|artifact-metadata|attestations|checks|contents|deployments|discussions|id-token|issues|models|packages|pages|pull-requests|repository-projects|security-events|statuses)\s*:\s*(read|write)\b`)
	readmeName      = regexp.MustCompile(`(?i)^readme(?:\.[a-z]+)?$`)
)

// GitHub is what is read from the repository of an action.
type GitHub interface {
	Repository(ctx context.Context, name string) (github.Repository, error)
	TagCommit(ctx context.Context, repository, tag string) (string, error)
	Branches(ctx context.Context, repository, prefix string) ([]github.Branch, error)
	Contains(ctx context.Context, repository, head, commit string) (bool, error)
	Tree(ctx context.Context, repository, commit string) ([]github.TreeEntry, error)
	Blob(ctx context.Context, repository, sha string) ([]byte, error)
}

// Enricher adds what the repository of each updated action says.
type Enricher struct {
	GitHub GitHub

	sides map[string]side
}

// Name says what is missing when Enrich fails.
func (e *Enricher) Name() string {
	return enricherName
}

// Enrich looks up every action. It fails if GitHub does not answer, and the
// update then stays without its facts.
func (e *Enricher) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	for index := range snapshot.Updates {
		update := &snapshot.Updates[index]
		if update.Datasource != facts.GitHubActions {
			continue
		}
		found, err := e.examine(ctx, *update, snapshot.Updates)
		if err != nil {
			return fmt.Errorf("examine %s: %w", update.Package, err)
		}
		update.Action = &found
	}
	return nil
}

func (e *Enricher) examine(ctx context.Context, update facts.Update, all []facts.Update) (facts.ActionChange, error) {
	name := facts.ActionRepository(update.Package)
	repository, err := e.GitHub.Repository(ctx, name)
	if errors.Is(err, github.ErrNotFound) || err == nil && !Usable(repository, name) {
		return facts.ActionChange{Unreadable: notPublic, NotFoundOn: onlyDefault}, nil
	}
	if err != nil {
		return facts.ActionChange{}, err
	}
	found, err := e.compare(ctx, update, all)
	if err != nil {
		return facts.ActionChange{}, err
	}
	found.ReplacedCommit, err = e.GitHub.TagCommit(ctx, name, update.OldVersion)
	if err != nil && !errors.Is(err, github.ErrNotFound) {
		return facts.ActionChange{}, err
	}
	found.Branch, found.NotFoundOn, err = e.branchWith(ctx, repository, update.NewDigest)
	return found, err
}

// Usable reports whether everyone can read a repository, and whether it still
// has the name a workflow uses. Whoever takes over an old name gets its users.
func Usable(repository github.Repository, name string) bool {
	return repository.Public && strings.EqualFold(repository.FullName, name)
}

// branchWith looks for a commit on the default branch and then on the
// branches of older releases. A tag alone can point to anything, also to a
// commit that only a fork has.
func (e *Enricher) branchWith(ctx context.Context, repository github.Repository, commit string) (branch, lookedOn string, err error) {
	first, _, err := e.searchBranches(ctx, repository.FullName, repository.DefaultBranch, commit, func(name string) bool { return name == repository.DefaultBranch })
	if first != "" || err != nil {
		return first, "", err
	}
	older, known, err := e.searchBranches(ctx, repository.FullName, "", commit, func(name string) bool { return name != repository.DefaultBranch && KeepsOlderReleases(name) })
	if older != "" || err != nil {
		return older, "", err
	}
	if known > maxBranches {
		return "", fmt.Sprintf(onSomeBranches, maxBranches, known), nil
	}
	return "", fmt.Sprintf(onAllBranches, known), nil
}

// KeepsOlderReleases reports whether a branch has a name that projects give to
// the branches of their older versions, which are searched for a commit.
func KeepsOlderReleases(branch string) bool {
	return releaseBranch.MatchString(branch)
}

// searchBranches also returns how many branches are wanted.
func (e *Enricher) searchBranches(ctx context.Context, repository, prefix, commit string, wanted func(name string) bool) (branch string, known int, err error) {
	branches, err := e.GitHub.Branches(ctx, repository, prefix)
	if err != nil {
		return "", 0, err
	}
	branches = slices.DeleteFunc(branches, func(found github.Branch) bool { return !wanted(found.Name) })
	for _, candidate := range branches[:min(len(branches), maxBranches)] {
		contains, err := e.GitHub.Contains(ctx, repository, candidate.Head, commit)
		if err != nil && !errors.Is(err, github.ErrNotFound) {
			return "", 0, err
		}
		if contains {
			return candidate.Name, len(branches), nil
		}
	}
	return "", len(branches), nil
}

// Inner returns the actions that a composite action pins in its own steps and
// that the update moves, each as an update of its own that every check looks at
// like any other. It follows one level only: an action that is itself pinned
// inside another has none. Above a small number it returns none either, so that
// all of them stay differences of the definition, which need a person.
func (e *Enricher) Inner(ctx context.Context, update facts.Update) ([]facts.Update, error) {
	if update.Datasource != facts.GitHubActions {
		return nil, nil
	}
	before, after, err := e.sidesOf(ctx, update)
	if err != nil {
		return nil, err
	}
	var inner []facts.Update
	for _, pin := range innerPins(update, before, after) {
		inner = append(inner, facts.Update{
			Datasource: facts.GitHubActions, Package: pin.Name, OldVersion: pin.OldVersion, NewVersion: pin.NewVersion, OldDigest: pin.OldDigest, NewDigest: pin.NewDigest,
			Kind: version.Classify(pin.OldVersion, pin.NewVersion), Files: slices.Clone(update.Files),
			Inside: &facts.InnerUse{Action: update.Package, Commit: update.NewDigest, Step: pin.Step, Line: pin.Line, Inputs: pin.Inputs},
		})
	}
	return inner, nil
}

// innerPins reads the pins that moved in the steps of a composite action.
func innerPins(update facts.Update, before, after side) []change.ActionPin {
	composite := before.definition[runtimePlace].text == compositeUsing && after.definition[runtimePlace].text == compositeUsing
	if update.Inside != nil || cmp.Or(before.unreadable, after.unreadable) != "" || !composite {
		return nil
	}
	pins := change.ActionPins(before.content, after.content)
	if len(pins) > maxInnerPins {
		return nil
	}
	return pins
}

// withCheckedPins returns the old definition with the inner pins put in that
// are updates of the change, so that checks look at each of them. A pin without
// such an update stays a difference. If the result cannot be read, it is
// nothing, and everything differs.
func withCheckedPins(update facts.Update, before, after side, all []facts.Update) definition {
	pins := slices.DeleteFunc(innerPins(update, before, after), func(pin change.ActionPin) bool {
		wanted := facts.UpdateKey{Datasource: facts.GitHubActions, Package: pin.Name, OldVersion: pin.OldVersion, NewVersion: pin.NewVersion, OldDigest: pin.OldDigest, NewDigest: pin.NewDigest}
		return !slices.ContainsFunc(all, func(known facts.Update) bool { return known.Key() == wanted })
	})
	if len(pins) == 0 {
		return before.definition
	}
	patched, _ := readDefinition(definitions[0], change.WithActionPins(before.content, pins))
	return patched
}

func (e *Enricher) sidesOf(ctx context.Context, update facts.Update) (before, after side, err error) {
	repository, folder := facts.ActionRepository(update.Package), facts.ActionPath(update.Package)
	if before, err = e.read(ctx, repository, folder, update.OldDigest); err != nil {
		return side{}, side{}, err
	}
	after, err = e.read(ctx, repository, folder, update.NewDigest)
	return before, after, err
}

// compare reads both commits. What a commit contains never changes, so what
// was read is remembered. All are the updates of the change.
func (e *Enricher) compare(ctx context.Context, update facts.Update, all []facts.Update) (facts.ActionChange, error) {
	before, after, err := e.sidesOf(ctx, update)
	if err != nil {
		return facts.ActionChange{}, err
	}
	if reason := cmp.Or(before.unreadable, after.unreadable); reason != "" {
		return facts.ActionChange{Unreadable: reason}, nil
	}
	compared := compareDefinitions(withCheckedPins(update, before, after, all), after.definition, update)
	if before.builtFrom != after.builtFrom {
		compared.differences = append(compared.differences, "the file it builds its image from has other content")
	}
	found := facts.ActionChange{Differs: compared.differences, Loads: after.definition.loads()}
	found.Movable = slices.DeleteFunc(slices.Clone(found.Loads), pinnedLoad.MatchString)
	permissions := slices.DeleteFunc(slices.Sorted(maps.Keys(after.permissions)), func(name string) bool { return before.permissions[name] })
	for _, difference := range []struct {
		kind  facts.ActionDifferenceKind
		names []string
	}{
		{facts.InputsAdded, compared.added},
		{facts.InputsRepeatDefaults, compared.repeating},
		{facts.DefaultsNarrowed, compared.narrowed},
		{facts.PermissionsNamed, permissions},
		{facts.ActionFilesChanged, changedFiles(before.files, after.files)},
	} {
		if total := len(difference.names); total > 0 {
			found.Differences = append(found.Differences, facts.ActionDifference{Kind: difference.kind, Names: difference.names[:min(total, namesShown)], Total: total})
		}
	}
	return found, nil
}

func changedFiles(before, after map[string]string) []string {
	var changed []string
	for path, object := range after {
		if before[path] != object {
			changed = append(changed, path)
		}
	}
	for path := range before {
		if _, kept := after[path]; !kept {
			changed = append(changed, path)
		}
	}
	slices.Sort(changed)
	return changed
}

// side is an action at one commit, or the reason why it cannot be read.
type side struct {
	unreadable  string
	content     []byte
	definition  definition
	builtFrom   string
	permissions map[string]bool
	files       map[string]string
}

func (e *Enricher) read(ctx context.Context, repository, folder, commit string) (side, error) {
	key := folder + " " + commit
	if known, found := e.sides[key]; found {
		return known, nil
	}
	entries, err := e.GitHub.Tree(ctx, repository, commit)
	found := side{unreadable: noDefinition}
	switch {
	case errors.Is(err, github.ErrIncomplete):
		found.unreadable = tooManyFiles
	case errors.Is(err, github.ErrNotFound):
	case err != nil:
		return side{}, err
	default:
		if found, err = e.readFiles(ctx, repository, folder, entries); err != nil {
			return side{}, err
		}
	}
	if e.sides == nil || len(e.sides) >= maxRemembered {
		e.sides = map[string]side{}
	}
	e.sides[key] = found
	return found, nil
}

func (e *Enricher) readFiles(ctx context.Context, repository, folder string, entries []github.TreeEntry) (side, error) {
	found := side{files: map[string]string{}}
	var text strings.Builder
	var definitionFile github.TreeEntry
	for _, entry := range entries {
		found.files[entry.Path] = entry.Mode + " " + entry.SHA
		name, parent := path.Base(entry.Path), path.Dir(entry.Path)
		inFolder := parent == path.Clean(folder)
		switch isDefinition := inFolder && slices.Contains(definitions, name); {
		case isDefinition && definitionFile.Path != "":
			return side{unreadable: twoDefinitions}, nil
		case isDefinition:
			definitionFile = entry
		case name == attributesFile && (parent == "." || inFolder || strings.HasPrefix(folder, parent+"/")):
			attributes, err := e.GitHub.Blob(ctx, repository, entry.SHA)
			if err != nil {
				return side{}, err
			}
			if changesArchive.Match(attributes) {
				return side{unreadable: fmt.Sprintf(otherArchive, entry.Path)}, nil
			}
		case readmeName.MatchString(name) && (parent == "." || inFolder) && entry.Regular():
			readme, err := e.GitHub.Blob(ctx, repository, entry.SHA)
			if err != nil {
				return side{}, err
			}
			text.Write(readme)
			text.WriteString("\n")
		}
	}
	if definitionFile.Path == "" {
		return side{unreadable: noDefinition}, nil
	}
	if !definitionFile.Regular() {
		return side{unreadable: fmt.Sprintf(notAFile, definitionFile.Path)}, nil
	}
	content, err := e.GitHub.Blob(ctx, repository, definitionFile.SHA)
	if err != nil {
		return side{}, err
	}
	var readable bool
	if found.definition, readable = readDefinition(definitionFile.Path, content); !readable {
		return side{unreadable: notValid}, nil
	}
	found.content = content
	if name := found.definition.builtFrom(); name != "" {
		index := slices.IndexFunc(entries, func(entry github.TreeEntry) bool {
			return !strings.Contains(name, ":") && entry.Path == path.Join(folder, name) && entry.Regular()
		})
		if index < 0 {
			return side{unreadable: fmt.Sprintf(notAFile, path.Join(folder, name))}, nil
		}
		found.builtFrom = entries[index].SHA
	}
	text.Write(content)
	found.permissions = map[string]bool{}
	for _, match := range namedPermission.FindAllStringSubmatch(text.String(), -1) {
		found.permissions[match[1]+": "+match[2]] = true
	}
	return found, nil
}
