package controller

import (
	"context"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/uvlock"
)

const (
	severalLocks = "several uv.lock files change, and only one is compared"
	lockNotAlone = "uv.lock is compared only if it is the only file that changes"
	lockNotBoth  = "uv.lock is compared only if it exists before and after"
	lockNotPlain = "(file mode) uv.lock is a link or submodule, or its mode changed"
)

// addLocks adds the packages of pypi.org that the one changed uv.lock file
// moves. Only the comparison of its two texts says which they are: if anything
// speaks against it, the change has no such update, so that no name from a
// lock file that was not compared reaches a rule or pypi.org.
func (g gatherer) addLocks(ctx context.Context, subject facts.Subject, known trees, locks []change.File, alone bool, result *reading) error {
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
	compared := uvlock.Compare(lock.Before, lock.After)
	for _, problem := range compared.Problems {
		needsPerson(problem)
	}
	for _, moved := range compared.Moved {
		result.Updates = append(result.Updates, moved.Update(lock.Path))
	}
	return nil
}
