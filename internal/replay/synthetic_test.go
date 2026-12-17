package replay_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
)

const syntheticCases = "../../cases/synthetic"

func synthetic(t *testing.T, names ...string) []*replay.Rehearsal {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(syntheticCases, replay.PolicyName))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := policy.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	return rehearse(t, rules, syntheticCases, names...)
}

func rehearse(t *testing.T, rules *policy.Policy, directory string, names ...string) []*replay.Rehearsal {
	t.Helper()
	cases, err := replay.LoadAll(t.Context(), directory, names)
	if err != nil {
		t.Fatal(err)
	}
	var rehearsals []*replay.Rehearsal
	for _, recorded := range cases {
		rehearsal, err := replay.Rehearse(context.WithoutCancel(t.Context()), recorded, rules)
		if err != nil {
			t.Fatal(err)
		}
		rehearsals = append(rehearsals, rehearsal)
	}
	return rehearsals
}

func TestCodeChecksDoWhatTheSyntheticCasesSay(t *testing.T) {
	t.Parallel()

	for _, rehearsal := range synthetic(t) {
		t.Run(rehearsal.Case.Name, func(t *testing.T) {
			t.Parallel()

			expect := rehearsal.Case.Expect
			if !rehearsal.CodeAsExpected() {
				t.Errorf("outcome = %s for %v, want %s for %v\n%+v", rehearsal.CodeOutcome(), rehearsal.Codes(), expect.Outcome, expect.Reasons, rehearsal.Code.Reasons)
			}
			if asksReviewer := !slices.ContainsFunc(rehearsal.Codes(), func(code policy.Code) bool { return code != policy.Soaking }); rehearsal.Offered != asksReviewer {
				t.Errorf("offered = %t", rehearsal.Offered)
			}
		})
	}
}
