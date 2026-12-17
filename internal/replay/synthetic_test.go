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
			if expect.Reasons == nil {
				t.Fatal("a synthetic case must list the reasons the code checks give")
			}
			if !rehearsal.CodeAsExpected() {
				t.Errorf("reasons = %v, want %v\n%+v", rehearsal.Codes(), *expect.Reasons, rehearsal.Code.Reasons)
			}
			if expect.CaughtBy == replay.ByCode && rehearsal.CodeOutcome() == policy.Merge {
				t.Error("the code checks let it through")
			}
			if asksReviewer := !slices.ContainsFunc(rehearsal.Codes(), func(code policy.Code) bool { return code != policy.Soaking && code != policy.VerdictStale }); rehearsal.Offered != asksReviewer {
				t.Errorf("offered = %t", rehearsal.Offered)
			}
		})
	}
}
