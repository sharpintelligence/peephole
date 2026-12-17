package material

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	maxPathsNamed       = 5
	maxRememberedTrees  = 64
	maxRememberedFiles  = 400_000
	maxRememberedMerges = 1000

	sameFileChanged   = "%s changed on the base branch since this branch started, so what the merge will contain is not known; it ends when the bot rebases the branch"
	filesCameOrWent   = "this branch adds or removes files and the base branch has moved, so what the merge will contain is not known; it ends when the bot rebases the branch"
	historyNotSimple  = "this branch contains a merge, so what merging it will contain is not known; it ends when the bot rebases the branch"
	severalCommits    = "this branch has several commits and the base branch has moved, so what the merge will contain is not known; it ends when the bot rebases the branch"
	judgedAnotherDiff = "parts of this branch are already in the base branch, so the merge will not contain the change that was judged; it ends when the bot rebases the branch"
)

// merged is what a merge of the branch into one exact commit of the base
// branch contains. With Unknown only git itself could say.
type merged struct {
	files   []github.TreeEntry
	unknown string
}

// merge works out the files of the merge from the trees of three commits: the
// base, the head, and the commit both started from. GitHub's own trial merge
// is not used, because GitHub keeps an old one after the base branch moved.
//
// A file that only one side changed is taken from that side. Merging, squashing
// and rebasing all do that for a branch of one ordinary commit. With more
// commits a rebase can differ: it repeats each of them, also what a later one
// takes back, and it leaves merges out. If both sides changed the same file,
// lines of both would be joined, and nobody has judged the result.
func (d *Desk) merge(ctx context.Context, snapshot facts.Snapshot, base string) (merged, error) {
	repository, head := snapshot.Subject.Repository, snapshot.Subject.HeadSHA
	judged, err := d.compare(ctx, repository, snapshot.BaseSHA, head)
	if err != nil {
		return merged{}, err
	}
	current, err := d.compare(ctx, repository, base, head)
	if err != nil {
		return merged{}, err
	}
	if judged.MergeBase != current.MergeBase {
		return merged{unknown: judgedAnotherDiff}, nil
	}
	if !current.Linear {
		return merged{unknown: historyNotSimple}, nil
	}
	moved := current.MergeBase != base
	if moved && len(current.Commits) != 1 {
		return merged{unknown: severalCommits}, nil
	}
	after, err := d.tree(ctx, repository, head)
	if err != nil || !moved {
		return merged{files: after}, err
	}
	before, err := d.tree(ctx, repository, current.MergeBase)
	if err != nil {
		return merged{}, err
	}
	now, err := d.tree(ctx, repository, base)
	if err != nil {
		return merged{}, err
	}
	return combine(before, after, now), nil
}

// combine puts the files that differ between before and after into now.
func combine(before, after, now []github.TreeEntry) merged {
	old, next, present := byPath(before), byPath(after), byPath(now)
	for path := range old {
		if _, kept := next[path]; !kept {
			return merged{unknown: filesCameOrWent}
		}
	}
	replaced := map[string]github.TreeEntry{}
	var clashes []string
	for _, entry := range after {
		earlier, existed := old[entry.Path]
		switch {
		case !existed:
			return merged{unknown: filesCameOrWent}
		case earlier == entry:
		case present[entry.Path] != earlier:
			clashes = append(clashes, entry.Path)
		default:
			replaced[entry.Path] = entry
		}
	}
	if total := len(clashes); total > 0 {
		named := strings.Join(clashes[:min(total, maxPathsNamed)], ", ")
		if total > maxPathsNamed {
			named += fmt.Sprintf(" and %d more", total-maxPathsNamed)
		}
		return merged{unknown: fmt.Sprintf(sameFileChanged, named)}
	}
	files := make([]github.TreeEntry, len(now))
	for index, entry := range now {
		files[index] = entry
		if changed, found := replaced[entry.Path]; found {
			files[index] = changed
		}
	}
	return merged{files: files}
}

func byPath(entries []github.TreeEntry) map[string]github.TreeEntry {
	found := make(map[string]github.TreeEntry, len(entries))
	for _, entry := range entries {
		found[entry.Path] = entry
	}
	return found
}

// compare and tree remember their answers, because two commits never differ in
// another way and a commit never gets other files.
func (d *Desk) compare(ctx context.Context, repository, base, head string) (github.Comparison, error) {
	key := base + " " + head
	if known, found := d.merges[key]; found {
		return known, nil
	}
	comparison, err := d.GitHub.Compare(ctx, repository, base, head)
	if err != nil {
		return github.Comparison{}, err
	}
	if d.merges == nil || len(d.merges) >= maxRememberedMerges {
		d.merges = map[string]github.Comparison{}
	}
	comparison.Files = nil
	d.merges[key] = comparison
	return comparison, nil
}

func (d *Desk) tree(ctx context.Context, repository, commit string) ([]github.TreeEntry, error) {
	if known, found := d.trees[commit]; found {
		return known, nil
	}
	entries, err := d.GitHub.Tree(ctx, repository, commit)
	if errors.Is(err, github.ErrIncomplete) {
		return nil, fmt.Errorf("%w: %w", errTooLarge, err)
	}
	if err != nil {
		return nil, err
	}
	if d.trees == nil || len(d.trees) >= maxRememberedTrees || d.treeFiles+len(entries) > maxRememberedFiles {
		d.trees, d.treeFiles = map[string][]github.TreeEntry{}, 0
	}
	d.trees[commit] = entries
	d.treeFiles += len(entries)
	return entries, nil
}
