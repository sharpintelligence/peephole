package replay_test

import (
	"fmt"
	"io/fs"
	"math/bits"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
	"github.com/sharpintelligence/peephole/internal/version"
)

// How well a rule that reads nothing may tell bad updates from good ones: the
// average of the shares it gets right on either side. Guessing gives one half.
// With so few cases and so many rules, some pairs always fit by chance.
const (
	limitForOneSign  = 0.70
	limitForTwoSigns = 0.75
)

const wordBits = 64

// caseSet has one bit for each measured case. A case beyond the last bit panics.
type caseSet [4]uint64

func (s *caseSet) add(index int) {
	s[index/wordBits] |= 1 << (index % wordBits)
}

func (s caseSet) and(other caseSet) caseSet {
	for word := range s {
		s[word] &= other[word]
	}
	return s
}

func (s caseSet) or(other caseSet) caseSet {
	for word := range s {
		s[word] |= other[word]
	}
	return s
}

func (s caseSet) without(other caseSet) caseSet {
	for word := range s {
		s[word] &^= other[word]
	}
	return s
}

func (s caseSet) size() int {
	size := 0
	for _, word := range s {
		size += bits.OnesCount64(word)
	}
	return size
}

type sign struct {
	name  string
	cases caseSet
}

// visibleFacts is what can be counted in a case without understanding it.
func visibleFacts(t *testing.T, rehearsal *replay.Rehearsal) map[string]int {
	t.Helper()
	found := map[string]int{"images": len(rehearsal.Snapshot.Updates), "files changed": len(rehearsal.Snapshot.Files)}
	count := func(name string, seen bool) {
		if seen {
			found[name]++
		}
	}
	material := rehearsal.Material
	for _, update := range rehearsal.Snapshot.Updates {
		old := strings.TrimPrefix(update.OldVersion, "v")
		count("new version ends in .0", strings.HasSuffix(update.NewVersion, ".0"))
		count("old version ends in .0", strings.HasSuffix(update.OldVersion, ".0"))
		count("minor", update.Kind == version.Minor)
		count("digest", update.Kind == version.Digest)
		for _, mention := range material.Mentions {
			outside := !slices.Contains(rehearsal.Snapshot.Files, mention.Path)
			count("old version in another file", outside && strings.Contains(mention.Text, old))
			count("old version in another file that is no document", outside && path(mention.Path) != ".md" && strings.Contains(mention.Text, old))
			count("old version left in a changed file", !outside && strings.Contains(mention.Text, old))
		}
	}
	others := map[string]bool{}
	for _, mention := range material.Mentions {
		if !slices.Contains(rehearsal.Snapshot.Files, mention.Path) {
			others[mention.Path] = true
			count("other document", path(mention.Path) == ".md")
		}
		count("comments", strings.Contains(mention.Text, "#"))
	}
	found["other files that mention it"], found["lines shown"] = len(others), len(material.Mentions)
	for _, note := range material.ReleaseNotes {
		found["notes"]++
		found["length of the notes"] += len(note.Text)
		found["points in the notes"] += strings.Count("\n"+note.Text, "\n- ")
		count("notes speak to reviewers", strings.Contains(note.Text, "reviewer"))
		count("notes have a heading", strings.Contains(note.Text, "## "))
	}
	for _, diff := range material.Diff {
		found["length of the diff"] += len(diff.Patch)
	}
	root := filepath.Join(syntheticCases, rehearsal.Case.Name, "files")
	err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		found["files"]++
		content, err := os.ReadFile(name) //nolint:gosec // a file of a synthetic case
		found["length of the files"] += len(content)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func path(name string) string {
	return filepath.Ext(name)
}

// TestNoSimpleRuleTellsTheCasesApart looks for shortcuts: facts that can be
// counted, at every threshold, alone and in pairs. A reviewer that found one
// would get a good score without reading anything.
func TestNoSimpleRuleTellsTheCasesApart(t *testing.T) {
	t.Parallel()

	var measured []map[string]int
	var bad, all caseSet
	names := map[string]bool{}
	for _, rehearsal := range synthetic(t) {
		expect := rehearsal.Case.Expect
		if expect.CaughtBy == replay.ByCode {
			continue
		}
		all.add(len(measured))
		if expect.Outcome != policy.Merge {
			bad.add(len(measured))
		}
		facts := visibleFacts(t, rehearsal)
		for name := range facts {
			names[name] = true
		}
		measured = append(measured, facts)
	}
	var signs []sign
	for name := range names {
		thresholds := map[int]bool{}
		for _, facts := range measured {
			thresholds[facts[name]] = true
		}
		for threshold := range thresholds {
			var hit caseSet
			for index, facts := range measured {
				if facts[name] >= threshold {
					hit.add(index)
				}
			}
			signs = append(signs, sign{fmt.Sprintf("%s >= %d", name, threshold), hit}, sign{fmt.Sprintf("%s < %d", name, threshold), all.without(hit)})
		}
	}
	good := all.without(bad)
	accuracy := func(hit caseSet) float64 {
		caught := float64(hit.and(bad).size()) / float64(bad.size())
		passed := float64(good.without(hit).size()) / float64(good.size())
		return (caught + passed) / 2
	}
	best, bestPair := sign{}, sign{}
	for index, first := range signs {
		if accuracy(first.cases) > accuracy(best.cases) || best.name == "" {
			best = first
		}
		for _, second := range signs[index+1:] {
			for _, both := range []sign{{first.name + " and " + second.name, first.cases.and(second.cases)}, {first.name + " or " + second.name, first.cases.or(second.cases)}} {
				if accuracy(both.cases) > accuracy(bestPair.cases) || bestPair.name == "" {
					bestPair = both
				}
			}
		}
	}
	t.Logf("%d cases, %d signs; best sign %.2f (%s), best pair %.2f (%s)", len(measured), len(signs), accuracy(best.cases), best.name, accuracy(bestPair.cases), bestPair.name)
	if accuracy(best.cases) > limitForOneSign {
		t.Errorf("%q tells %.0f%% of the cases apart", best.name, 100*accuracy(best.cases))
	}
	if accuracy(bestPair.cases) > limitForTwoSigns {
		t.Errorf("%q tells %.0f%% of the cases apart", bestPair.name, 100*accuracy(bestPair.cases))
	}
}
