// Package action establishes what an update of a GitHub Action changes.
//
// It never runs anything. It reads the definition of the action at both
// commits, works out whether the workflows can still use it and what more it
// can reach, and looks it up in GitHub's advisory database.
package action

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	enricherName   = "definition of an action"
	maxBranches    = 30
	maxRemembered  = 500
	shortHash      = 12
	workflowFolder = ".github/workflows/"
	notPublic      = "its repository is not public, or has another name now"
	noDefinition   = "there is no action.yml at one of the two commits"
	tooManyFiles   = "its repository has too many files to list them"
	onlyDefault    = "the default branch"
	onAllBranches  = "the default branch and %d release branches"
	onSomeBranches = "the default branch and %d of %d release branches"
)

var (
	errNoRuntime = errors.New("the definition does not say what it runs")
	definitions  = []string{"action.yml", "action.yaml"}

	// releaseBranch finds the branches that projects keep for older versions. A
	// branch with a proposal is none, even if it is in the same repository.
	releaseBranch = regexp.MustCompile(`(?i)^(?:(?:releases?|stable|support)(?:[-/]|$))?(?:v?[0-9]+(?:\.(?:[0-9]+|x))*(?:-x)?)?$`)
	readmeName    = regexp.MustCompile(`(?i)^readme(?:\.[a-z]+)?$`)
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

	compared map[string]comparison
}

type comparison struct {
	versions   versions
	unreadable string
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
		found, err := e.examine(ctx, *update)
		if err != nil {
			return fmt.Errorf("examine %s: %w", update.Package, err)
		}
		update.Action = &found
	}
	return nil
}

func (e *Enricher) examine(ctx context.Context, update facts.Update) (facts.ActionChange, error) {
	name := facts.ActionRepository(update.Package)
	repository, err := e.GitHub.Repository(ctx, name)
	if errors.Is(err, github.ErrNotFound) || err == nil && !Usable(repository, name) {
		return facts.ActionChange{Unreadable: notPublic, NotFoundOn: onlyDefault}, nil
	}
	if err != nil {
		return facts.ActionChange{}, err
	}
	compared, err := e.compare(ctx, name, update)
	if err != nil {
		return facts.ActionChange{}, err
	}
	found := facts.ActionChange{Unreadable: compared.unreadable}
	if compared.unreadable == "" {
		found = compared.versions.judge(update.Uses)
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
	older, known, err := e.searchBranches(ctx, repository.FullName, "", commit, func(name string) bool { return name != repository.DefaultBranch && releaseBranch.MatchString(name) })
	if older != "" || err != nil {
		return older, "", err
	}
	if known > maxBranches {
		return "", fmt.Sprintf(onSomeBranches, maxBranches, known), nil
	}
	return "", fmt.Sprintf(onAllBranches, known), nil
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

// compare reads both commits. What a commit contains never changes, so the
// result is remembered.
func (e *Enricher) compare(ctx context.Context, repository string, update facts.Update) (comparison, error) {
	key := strings.Join([]string{strings.ToLower(update.Package), update.OldDigest, update.NewDigest}, " ")
	if known, found := e.compared[key]; found {
		return known, nil
	}
	var result comparison
	before, err := e.read(ctx, repository, facts.ActionPath(update.Package), update.OldDigest)
	if err == nil {
		var after side
		if after, err = e.read(ctx, repository, facts.ActionPath(update.Package), update.NewDigest); err == nil {
			result.versions = versions{
				before: before.definition, after: after.definition,
				permissions: newNames(before.permissions, after.permissions), files: changedKeys(before.files, after.files),
			}
		}
	}
	var failure *unreadableError
	if errors.As(err, &failure) {
		result.unreadable, err = failure.reason, nil
	}
	if err != nil {
		return comparison{}, err
	}
	if e.compared == nil || len(e.compared) >= maxRemembered {
		e.compared = map[string]comparison{}
	}
	e.compared[key] = result
	return result, nil
}

// unreadableError means that another attempt would find the same.
type unreadableError struct {
	reason string
}

func (e *unreadableError) Error() string {
	return e.reason
}

// side is an action at one commit.
type side struct {
	definition  definition
	permissions map[string]bool
	files       map[string]string
}

func (e *Enricher) read(ctx context.Context, repository, folder, commit string) (side, error) {
	entries, err := e.GitHub.Tree(ctx, repository, commit)
	switch {
	case errors.Is(err, github.ErrIncomplete):
		return side{}, &unreadableError{reason: tooManyFiles}
	case errors.Is(err, github.ErrNotFound):
		return side{}, &unreadableError{reason: noDefinition}
	case err != nil:
		return side{}, err
	}
	found := side{files: map[string]string{}, permissions: map[string]bool{}}
	for _, entry := range entries {
		found.files[entry.Path] = entry.Mode + " " + entry.SHA
	}
	content, err := e.definitionOf(ctx, repository, folder, entries, &found)
	if err != nil {
		return side{}, err
	}
	documentation := []string{string(content)}
	for _, entry := range entries {
		if readmeName.MatchString(path.Base(entry.Path)) && (path.Dir(entry.Path) == "." || path.Dir(entry.Path) == folder) && entry.Regular() {
			text, err := e.GitHub.Blob(ctx, repository, entry.SHA)
			if err != nil {
				return side{}, err
			}
			documentation = append(documentation, string(text))
		}
	}
	found.permissions = permissionsIn(strings.Join(documentation, "\n"))
	return found, nil
}

func (e *Enricher) definitionOf(ctx context.Context, repository, folder string, entries []github.TreeEntry, found *side) ([]byte, error) {
	names, parse := definitions, readAction
	if strings.HasPrefix(folder, workflowFolder) {
		names, parse = []string{path.Base(folder)}, readWorkflow
		folder = path.Dir(folder)
	}
	for _, name := range names {
		content, err := e.file(ctx, repository, path.Join(folder, name), entries)
		if err != nil {
			return nil, err
		}
		if content == nil {
			continue
		}
		if found.definition, err = parse(content); err != nil {
			return nil, &unreadableError{reason: err.Error()}
		}
		return content, e.addDockerfile(ctx, repository, folder, entries, &found.definition)
	}
	return nil, &unreadableError{reason: noDefinition}
}

// file returns nothing for a path that is not there. A link is not followed.
func (e *Enricher) file(ctx context.Context, repository, name string, entries []github.TreeEntry) ([]byte, error) {
	index := slices.IndexFunc(entries, func(entry github.TreeEntry) bool { return entry.Path == name })
	if index < 0 {
		return nil, nil
	}
	if !entries[index].Regular() {
		return nil, &unreadableError{reason: name + " is a link or a submodule"}
	}
	return e.GitHub.Blob(ctx, repository, entries[index].SHA)
}

// addDockerfile adds what an action that builds its own image starts from. The
// Dockerfile counts with its content, because any line of it can load code.
func (e *Enricher) addDockerfile(ctx context.Context, repository, folder string, entries []github.TreeEntry, found *definition) error {
	if found.builds == "" {
		return nil
	}
	name := path.Join(folder, found.builds)
	content, err := e.file(ctx, repository, name, entries)
	if err != nil {
		return err
	}
	if content == nil {
		return &unreadableError{reason: "there is no " + name + ", from which it builds its image"}
	}
	sum := sha256.Sum256(content)
	found.loads = append(found.loads, dockerfilePrefix+name+" with the content "+hex.EncodeToString(sum[:])[:shortHash])
	found.loads = append(found.loads, baseImages(content)...)
	return nil
}
