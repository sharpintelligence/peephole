package policy_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/policy"
)

func TestCarriable(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		reasons []policy.Reason
		want    bool
	}{
		"nothing refused":          {want: true},
		"a checksum left behind":   {reasons: []policy.Reason{{Code: policy.CheckFailed}, {Code: policy.UnexpectedChange}, {Code: policy.VerdictMissing}}, want: true},
		"somebody else pushed":     {reasons: []policy.Reason{{Code: policy.CheckFailed}, {Code: policy.ForeignPush}}},
		"an unverified commit":     {reasons: []policy.Reason{{Code: policy.UnverifiedCommit}}},
		"facts missing":            {reasons: []policy.Reason{{Code: policy.IncompleteData}}},
		"closed":                   {reasons: []policy.Reason{{Code: policy.NotOpen}}},
		"in conflict":              {reasons: []policy.Reason{{Code: policy.MergeConflict}}},
		"from a fork":              {reasons: []policy.Reason{{Code: policy.ForeignRepository}}},
		"a pull request by people": {reasons: []policy.Reason{{Code: policy.ForeignAuthor}}},
		"into another branch":      {reasons: []policy.Reason{{Code: policy.UnexpectedBase}}},
		"pushes unknown":           {reasons: []policy.Reason{{Code: policy.PushHistoryBehind}}},
		"broken":                   {reasons: []policy.Reason{{Code: policy.InternalError}}},
	} {
		if got := (policy.Decision{Reasons: test.reasons}).Carriable(); got != test.want {
			t.Errorf("%s: Carriable() = %v", name, got)
		}
	}
}
