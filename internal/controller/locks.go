package controller

import (
	"context"
	"slices"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/uvlock"
)

const (
	severalLocks = "several uv.lock files change, and only one is compared"
	lockNotAlone = "uv.lock is compared only if nothing else changes but the pyproject.toml beside it"
	lockNotBoth  = "uv.lock is compared only if it exists before and after"
	lockNotPlain = "(file mode) uv.lock is a link or submodule, or its mode changed"

	projectNotBoth  = "pyproject.toml is compared only if it exists before and after"
	projectNotPlain = "(file mode) pyproject.toml is a link or submodule, or its mode changed"
)

// takeProject takes the pyproject.toml beside the only changed lock file out of
// the other changed files.
func takeProject(files, locks []change.File) (rest []change.File, project *change.File) {
	if len(locks) != 1 {
		return files, nil
	}
	index := slices.IndexFunc(files, func(file change.File) bool { return file.Path == uvlock.ProjectOf(locks[0].Path) })
	if index < 0 {
		return files, nil
	}
	found := files[index]
	return slices.Delete(slices.Clone(files), index, index+1), &found
}

// addLocks adds the packages of pypi.org that the one changed uv.lock file
// moves, also if the pyproject.toml beside it asks for the new versions. Only
// the comparison of the texts says which they are: if anything
// speaks against it, the change has no such update, so that no name from a
// lock file that was not compared reaches a rule or pypi.org.
func (g gatherer) addLocks(ctx context.Context, subject facts.Subject, known trees, locks []change.File, project *change.File, alone bool, result *reading) error {
	lock := locks[0]
	needsPerson := func(text string) {
		result.Unexpected = append(result.Unexpected, facts.Line{Path: lock.Path, Text: text})
	}
	switch {
	case len(locks) > 1:
		needsPerson(severalLocks)
		return nil
	case !alone:
		needsPerson(lockNotAlone)
		return nil
	case lock.Status != statusModified:
		needsPerson(lockNotBoth)
		return nil
	}
	if err := g.readFile(ctx, subject.Repository, known, &lock); err != nil {
		return err
	}
	if !lock.Regular {
		needsPerson(lockNotPlain)
		return nil
	}
	compared, err := g.compareLock(ctx, subject, known, lock, project, needsPerson)
	if err != nil {
		return err
	}
	for _, problem := range compared.Problems {
		needsPerson(problem)
	}
	for _, moved := range compared.Moved {
		update := moved.Update(lock.Path)
		if moved.Raised {
			update.Files = append(update.Files, project.Path)
		}
		result.Updates = append(result.Updates, update)
	}
	return nil
}

func (g gatherer) compareLock(ctx context.Context, subject facts.Subject, known trees, lock change.File, project *change.File, needsPerson func(string)) (uvlock.Result, error) {
	if project == nil {
		return uvlock.Compare(lock.Before, lock.After), nil
	}
	if project.Status != statusModified {
		needsPerson(projectNotBoth)
		return uvlock.Result{}, nil
	}
	if err := g.readFile(ctx, subject.Repository, known, project); err != nil {
		return uvlock.Result{}, err
	}
	if !project.Regular {
		needsPerson(projectNotPlain)
		return uvlock.Result{}, nil
	}
	return uvlock.CompareWithProject(lock.Before, lock.After, uvlock.Project{Before: project.Before, After: project.After}), nil
}
