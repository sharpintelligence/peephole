package controller

import (
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func TestWhenARepairIsOvertaken(t *testing.T) {
	t.Parallel()

	yes, no := true, false
	for name, test := range map[string]struct {
		codes     []policy.Code
		mergeable *bool
		want      bool
	}{
		"the base branch changed":          {[]policy.Code{policy.BaseChanged}, &yes, true},
		"it changed during the soak":       {[]policy.Code{policy.BaseChanged, policy.Soaking}, &yes, false},
		"a conflict":                       {[]policy.Code{policy.MergeConflict}, &no, true},
		"a conflict during the soak":       {[]policy.Code{policy.MergeConflict, policy.Soaking}, &no, true},
		"GitHub has not looked at it yet":  {[]policy.Code{policy.MergeConflict}, nil, false},
		"something else speaks against it": {[]policy.Code{policy.CheckFailed}, &yes, false},
	} {
		made := conclusion{snapshot: facts.Snapshot{Mergeable: test.mergeable}}
		for _, code := range test.codes {
			made.decision.Reasons = append(made.decision.Reasons, policy.Reason{Code: code})
		}
		if got := slices.ContainsFunc(made.decision.Reasons, overtaken(made)); got != test.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}
