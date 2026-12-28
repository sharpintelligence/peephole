package controller

import (
	"context"
	"path"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/miselock"
)

const (
	toolFilesNotPaired = "a version in mise.toml is compared only if exactly one mise.toml and the mise.lock beside it change"
	toolFilesNotBoth   = "mise.toml and mise.lock are compared only if both exist before and after"
	toolFilesNotPlain  = "(file mode) it is a link or submodule, or its mode changed"
)

// addToolFiles adds the tools that the one changed mise.toml moves together
// with the mise.lock beside it. Only the comparison of their texts says which
// they are, and only the policy which repository releases one. If anything
// speaks against it, the change has no such update.
func (g gatherer) addToolFiles(ctx context.Context, subject facts.Subject, known trees, files []change.File, result *reading) error {
	needsPerson := func(path, text string) {
		result.Unexpected = append(result.Unexpected, facts.Line{Path: path, Text: text})
	}
	everyFile := func(text string) {
		for _, file := range files {
			needsPerson(file.Path, text)
		}
	}
	slices.SortFunc(files, func(first, second change.File) int { return strings.Compare(second.Path, first.Path) })
	switch {
	case len(files) != 2 || path.Base(files[0].Path) != facts.MiseConfig || path.Join(path.Dir(files[0].Path), facts.MiseLock) != files[1].Path:
		everyFile(toolFilesNotPaired)
		return nil
	case files[0].Status != statusModified || files[1].Status != statusModified:
		everyFile(toolFilesNotBoth)
		return nil
	}
	refused := false
	for index := range files {
		if err := g.readFile(ctx, subject.Repository, known, &files[index]); err != nil {
			return err
		}
		if !files[index].Regular {
			needsPerson(files[index].Path, toolFilesNotPlain)
			refused = true
		}
		if change.HoldsSecret(files[index]) {
			result.SecretFiles = append(result.SecretFiles, files[index].Path)
		}
	}
	if refused {
		return nil
	}
	config, lock := files[0], files[1]
	listed := g.policy.ToolsOfMise()
	var names []string
	for _, tool := range listed {
		names = append(names, tool.Tool)
	}
	compared := miselock.Compare(miselock.Files{Config: config.Before, Lock: lock.Before}, miselock.Files{Config: config.After, Lock: lock.After}, names)
	for _, problem := range compared.Problems {
		needsPerson(path.Join(path.Dir(config.Path), problem.File), problem.Text)
	}
	for _, moved := range compared.Moved {
		tool := listed[slices.Index(names, moved.Name)]
		result.Updates = append(result.Updates, moved.Update([]string{config.Path, lock.Path}, tool.Repository, tool.ReleaseTag, tool.AdvisoryPackages))
	}
	result.Updates, result.Unexpected = change.OneTargetForATool(result.Updates, result.Unexpected)
	return nil
}
