// Package gomodule works out which Go modules a pull request moves.
//
// It reads go.mod and go.sum, both versions in full, and repeats the version
// selection of the go command from the go.mod files on the public proxy. It
// runs nothing and needs no checkout. What it cannot explain completely is a
// problem for a person.
package gomodule

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	checksumFileName   = "go.sum"
	workspaceFileName  = "go.work"
	vendorDirectory    = "vendor"
	incompatibleSuffix = "+incompatible"
)

// Files are the two files that decide what a build uses.
type Files struct {
	Module    []byte
	Checksums []byte
}

// Change is the change of one module. Owner is the owner of the repository,
// whose own modules are assumed to be private.
type Change struct {
	Owner  string
	Before Files
	After  Files
}

// Result is what the change does to the build. Updates lists every module
// whose selected version changes, also where go.mod does not name it. NotBuilt
// is set where go.sum has no hash of the content, because the go command then
// refuses to use it. An update
// without an old version is new, or had no code in the build before. Removed lists modules the build no longer
// has. With Problems, the other two are incomplete. AskAgain is set if a public
// service does not have a version, which can be because it is very new.
type Result struct {
	Updates  []facts.Update
	Removed  []string
	Problems []string
	AskAgain bool
}

// refusal is something a person has to judge. Any other error means that an
// answer is missing, which can change.
type refusal string

func (r refusal) Error() string { return string(r) }

func refuse(format string, values ...any) error {
	return refusal(fmt.Sprintf(format, values...))
}

// Reads reports whether the package reads a file of this name.
func Reads(filePath string) bool {
	base := path.Base(filePath)
	return base == moduleFileName || base == checksumFileName
}

// Locate returns the paths of go.mod and go.sum in a repository, or why its
// layout needs a person. A file may be listed more than once.
func Locate(files []string) (moduleFile, checksumFile, problem string) {
	for _, file := range files {
		switch path.Base(file) {
		case workspaceFileName:
			return "", "", "the repository has a workspace (" + file + "), and no check covers that yet"
		case moduleFileName:
			if moduleFile != "" && moduleFile != file {
				return "", "", "the repository has several modules, and no check covers that yet"
			}
			moduleFile = file
		}
	}
	if moduleFile == "" {
		return "", "", "the repository has no go.mod file"
	}
	checksumFile = path.Join(path.Dir(moduleFile), checksumFileName)
	vendored := path.Join(path.Dir(moduleFile), vendorDirectory) + "/"
	for _, file := range files {
		if strings.HasPrefix(file, vendored) {
			return "", "", "the repository keeps copies of its modules in " + vendored + ", and no check covers that yet"
		}
	}
	if !slices.Contains(files, checksumFile) {
		return "", "", "the repository has no go.sum file next to go.mod"
	}
	return moduleFile, checksumFile, ""
}

type analysis struct {
	client *Client
	owner  string
	main   string
}

func (a analysis) mayBePrivate(modulePath string) bool {
	segments := strings.Split(modulePath, "/")
	return modulePath == a.main || a.client.MayBePrivate(modulePath) || len(segments) > 1 && strings.EqualFold(segments[1], a.owner)
}

// Analyze reads a change. An error means that the proxy or the checksum
// database did not answer, so nothing is known yet.
func (c *Client) Analyze(ctx context.Context, change Change) (Result, error) {
	result, err := analysis{client: c, owner: change.Owner}.run(ctx, change)
	var problem refusal
	switch {
	case errors.As(err, &problem):
		return Result{Problems: []string{string(problem)}}, nil
	case errors.Is(err, errTooLarge):
		return Result{Problems: []string{err.Error()}}, nil
	case errors.Is(err, ErrMissing):
		return Result{Problems: []string{err.Error()}, AskAgain: true}, nil
	default:
		return result, err
	}
}

func (a analysis) run(ctx context.Context, change Change) (Result, error) {
	before, err := parseModuleFile(change.Before.Module)
	if err != nil {
		return Result{}, err
	}
	after, err := parseModuleFile(change.After.Module)
	if err != nil {
		return Result{}, err
	}
	oldSums, err := parseChecksums(change.Before.Checksums)
	if err != nil {
		return Result{}, err
	}
	newSums, err := parseChecksums(change.After.Checksums)
	if err != nil {
		return Result{}, err
	}
	if err := explain(before, after); err != nil {
		return Result{}, err
	}
	if bytes.Equal(change.Before.Module, change.After.Module) {
		return Result{}, refuse("go.sum changes although go.mod does not")
	}
	a.main = before.name
	oldList, err := a.selectVersions(ctx, before, oldSums)
	if err != nil {
		return Result{}, err
	}
	newList, err := a.selectVersions(ctx, after, newSums)
	if err != nil {
		return Result{}, err
	}
	if err := stillUsed(before, after, newList); err != nil {
		return Result{}, err
	}
	if err := a.verifyChecksums(ctx, oldSums, newSums, after, newList); err != nil {
		return Result{}, err
	}
	result, err := a.compare(ctx, oldList, newList, oldSums, newSums)
	for index := range result.Updates {
		required, named := after.requires[result.Updates[index].Package]
		result.Updates[index].Indirect = !named || required.indirect
	}
	markRaised(result.Updates, newList)
	return result, err
}

// markRaised finds modules whose new version is exactly what another module of
// the same change requires, so that this one chose it. Modules that require
// each other, also through others, choose nothing for one another: then
// somebody chose one of them.
func markRaised(updates []facts.Update, list buildList) {
	moved := map[module.Version]bool{}
	for _, update := range updates {
		moved[module.Version{Path: update.Package, Version: update.NewVersion}] = true
	}
	chosenBy := func(from module.Version) []module.Version {
		reached := []module.Version{from}
		for index := 0; index < len(reached); index++ {
			for _, required := range list.loaded[reached[index]] {
				if moved[required] && !slices.Contains(reached, required) {
					reached = append(reached, required)
				}
			}
		}
		return reached
	}
	for index, update := range updates {
		subject := module.Version{Path: update.Package, Version: update.NewVersion}
		below := chosenBy(subject)
		updates[index].Raised = slices.ContainsFunc(slices.Collect(maps.Keys(moved)), func(other module.Version) bool {
			return slices.Contains(list.loaded[other], subject) && !slices.Contains(below, other)
		})
	}
}

// stillUsed refuses to lose the requirement of a module that stays in the
// graph. The requirement fixed its version, or its code is still needed.
func stillUsed(before, after moduleFile, list buildList) error {
	for _, modulePath := range slices.Sorted(maps.Keys(before.requires)) {
		_, required := after.requires[modulePath]
		if selected, stays := list.selected[modulePath]; stays && !required {
			return refuse("go.mod no longer requires %s %s, but other modules still need %s", modulePath, before.requires[modulePath].version, selected)
		}
	}
	return nil
}

// verifyChecksums accepts a new hash only if the new build needs it and the
// checksum database confirms it.
func (a analysis) verifyChecksums(ctx context.Context, before, after checksums, file moduleFile, list buildList) error {
	for _, subject := range slices.SortedFunc(maps.Keys(after), compareVersions) {
		gained, changed := before[subject].compare(after[subject])
		if changed {
			return refuse("go.sum changes the hash of %s", subject)
		}
		if gained == (Hashes{}) {
			continue
		}
		selected := list.selected[subject.Path] == subject.Version
		if !selected && (gained.Content != "" || !list.hasLoaded(subject)) {
			return refuse("go.sum gains %s, which the build does not use", subject)
		}
		published, err := a.client.Hashes(ctx, subject)
		if err != nil {
			return err
		}
		if _, differs := published.compare(gained); differs {
			return refuse("go.sum names another hash for %s than the checksum database", subject)
		}
	}
	for _, required := range slices.Sorted(maps.Keys(file.requires)) {
		subject := module.Version{Path: required, Version: file.requires[required].version}
		if after[subject].Content == "" {
			return refuse("go.sum has no hash of the content of %s, which go.mod requires", subject)
		}
	}
	return nil
}

func compareVersions(first, second module.Version) int {
	return strings.Compare(first.String(), second.String())
}

func (a analysis) compare(ctx context.Context, before, after buildList, oldSums, newSums checksums) (Result, error) {
	var result Result
	for _, modulePath := range slices.Sorted(maps.Keys(after.selected)) {
		old := module.Version{Path: modulePath, Version: before.selected[modulePath]}
		next := module.Version{Path: modulePath, Version: after.selected[modulePath]}
		entersBuild := oldSums[old].Content == "" && newSums[next].Content != ""
		if old == next && !entersBuild {
			continue
		}
		if entersBuild {
			old.Version = ""
		}
		digest, err := a.digest(ctx, newSums, next, old.Version == "")
		if err != nil {
			return Result{}, err
		}
		result.Updates = append(result.Updates, facts.Update{
			Datasource: facts.Go, Package: modulePath, OldVersion: old.Version, NewVersion: next.Version,
			OldDigest: pinned(oldSums[old]), NewDigest: digest, Kind: classify(old.Version, next.Version),
			NotBuilt: newSums[next].Content == "",
		})
	}
	for _, modulePath := range slices.Sorted(maps.Keys(before.selected)) {
		if _, stays := after.selected[modulePath]; !stays {
			result.Removed = append(result.Removed, modulePath+" "+before.selected[modulePath])
		}
	}
	return result, nil
}

// pinned returns the strongest hash go.sum has: without one of the content,
// the go command refuses to use any code of the module.
func pinned(hashes Hashes) string {
	if hashes.Content != "" {
		return hashes.Content
	}
	return hashes.ModuleFile
}

// digest identifies the content of a version. A module that only takes part
// in the selection can be missing from go.sum; then the checksum database
// says what the version is. It is not asked about new modules, of which one
// go.mod file can name any number and which need a person anyway.
func (a analysis) digest(ctx context.Context, sums checksums, subject module.Version, isNew bool) (string, error) {
	if known := pinned(sums[subject]); known != "" || isNew {
		return known, nil
	}
	published, err := a.client.Hashes(ctx, subject)
	return published.ModuleFile, err
}

// classify orders versions as the go command does. A version without a tag
// can contain anything, so moving to or from one counts as a major update.
func classify(old, next string) version.Kind {
	switch {
	case old == "" || semver.Compare(old, next) >= 0:
		return version.Unknown
	case module.IsPseudoVersion(old) || module.IsPseudoVersion(next):
		return version.Major
	default:
		return version.Classify(strings.TrimSuffix(old, incompatibleSuffix), strings.TrimSuffix(next, incompatibleSuffix))
	}
}
