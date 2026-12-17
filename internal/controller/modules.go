package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/gomodule"
)

const statusModified = "modified"

// addModules adds the Go modules the change moves. The layout of the whole
// repository decides whether go.mod and go.sum are all that matters.
func (g gatherer) addModules(ctx context.Context, subject facts.Subject, known trees, changed []change.File, result *reading) error {
	for _, file := range changed {
		result.packageFiles = append(result.packageFiles, file.Path)
	}
	needsPerson := func(text string) {
		result.Unexpected = append(result.Unexpected, facts.Line{Path: changed[0].Path, Text: text})
	}
	var paths []string
	for _, entry := range slices.Concat(known.before, known.after) {
		paths = append(paths, entry.Path)
	}
	modulePath, checksumPath, problem := gomodule.Locate(paths)
	if problem != "" {
		needsPerson(problem)
		return nil
	}
	for _, file := range changed {
		if file.Status != statusModified || file.Path != modulePath && file.Path != checksumPath {
			needsPerson("go.mod and go.sum of the module are read, and only if both exist before and after")
			return nil
		}
	}
	moduleFile, regular, err := g.readModuleFile(ctx, subject.Repository, known, changed, modulePath)
	if err != nil {
		return err
	}
	checksumFile, regularToo, err := g.readModuleFile(ctx, subject.Repository, known, changed, checksumPath)
	if err != nil {
		return err
	}
	if !regular || !regularToo {
		needsPerson("(file mode) go.mod or go.sum is a link or submodule, or its mode changed")
		return nil
	}
	owner, _, _ := strings.Cut(subject.Repository, "/")
	moved, err := g.modules.Analyze(ctx, gomodule.Change{
		Owner:  owner,
		Before: gomodule.Files{Module: moduleFile.Before, Checksums: checksumFile.Before},
		After:  gomodule.Files{Module: moduleFile.After, Checksums: checksumFile.After},
	})
	if err != nil {
		return fmt.Errorf("work out the module versions: %w", err)
	}
	for _, text := range moved.Problems {
		needsPerson(text)
	}
	for _, update := range moved.Updates {
		update.Files = result.packageFiles
		result.Updates = append(result.Updates, update)
	}
	result.removed = moved.Removed
	return nil
}

// readModuleFile reads a file at both commits, also if it did not change.
func (g gatherer) readModuleFile(ctx context.Context, repository string, known trees, changed []change.File, path string) (file change.File, regular bool, err error) {
	file = change.File{Path: path, SHA: entryAt(known.after, path).SHA}
	if at := slices.IndexFunc(changed, func(other change.File) bool { return other.Path == path }); at >= 0 {
		file = changed[at]
	}
	err = g.readFile(ctx, repository, known, &file)
	return file, file.Regular, err
}
