package controller

import (
	"strconv"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func TestRememberedDiffsAreLimited(t *testing.T) {
	t.Parallel()

	g := gatherer{policy: &policy.Policy{}, diffs: map[string]reading{}}
	for index := range maxRememberedDiffs + 1 {
		if _, err := g.analyze(t.Context(), facts.Subject{HeadSHA: strconv.Itoa(index)}, github.Comparison{}); err != nil {
			t.Fatal(err)
		}
		want := index + 1
		if index == maxRememberedDiffs {
			want = 1
		}
		if len(g.diffs) != want {
			t.Fatalf("%d diffs are remembered after %d", len(g.diffs), index+1)
		}
	}
}
