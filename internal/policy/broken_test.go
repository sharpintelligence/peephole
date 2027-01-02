package policy_test

import (
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
)

func TestWhatACodingAgentIsAskedToRepair(t *testing.T) {
	t.Parallel()

	failed := policy.Reason{Code: policy.CheckFailed, Outcome: policy.Hold, Detail: "pytest"}
	holds := policy.Reason{Code: policy.VerdictHolds, Outcome: policy.Hold}
	objects := &review.Verdict{Report: &review.Report{Answers: map[review.Question]review.Answer{
		review.BreakingChanges: {Reply: review.Yes, Claims: []review.Claim{{Text: "The flag is gone.", Sources: []string{"run.sh:3"}}}},
		review.ShouldExist:     {Reply: review.Yes, Claims: []review.Claim{{Text: "It is a patch.", Sources: []string{"run.sh:4"}}}},
		review.Migrations:      {Reply: review.Unknown},
	}}}
	for name, test := range map[string]struct {
		decision policy.Decision
		snapshot facts.Snapshot
		want     []string
	}{
		"a failed check":          {policy.Decision{Reasons: []policy.Reason{failed, {Code: policy.Soaking, Outcome: policy.Hold}}}, facts.Snapshot{}, []string{"this check failed: pytest"}},
		"an objection":            {policy.Decision{Reasons: []policy.Reason{holds}, Verdict: objects}, facts.Snapshot{}, []string{"a reviewer objects (breaking_changes): The flag is gone. (run.sh:3)"}},
		"nothing":                 {policy.Decision{Reasons: []policy.Reason{{Code: policy.Soaking, Outcome: policy.Hold}}}, facts.Snapshot{}, nil},
		"a required check failed": {policy.Decision{Reasons: []policy.Reason{failed, {Code: policy.CheckMissing, Outcome: policy.Hold}}}, facts.Snapshot{}, []string{"this check failed: pytest"}},
		"overtaken":               {policy.Decision{Reasons: []policy.Reason{{Code: policy.BaseChanged, Outcome: policy.Hold, Detail: "uv.lock"}}}, facts.Snapshot{}, []string{"nobody knows whether it still works on the base branch, where the same files changed: uv.lock"}},
		"overtaken, but it soaks": {policy.Decision{Reasons: []policy.Reason{{Code: policy.BaseChanged, Outcome: policy.Hold}, {Code: policy.Soaking, Outcome: policy.Hold}}}, facts.Snapshot{}, nil},
		"checks still run":        {policy.Decision{Reasons: []policy.Reason{failed, {Code: policy.CheckPending, Outcome: policy.Hold}}}, facts.Snapshot{}, nil},
		"a person decides":        {policy.Decision{Reasons: []policy.Reason{failed, {Code: policy.SecretChange, Outcome: policy.NeedsPerson}}}, facts.Snapshot{}, nil},
		"somebody else pushed":    {policy.Decision{Reasons: []policy.Reason{failed, {Code: policy.ForeignPush, Outcome: policy.NeedsPerson}}}, facts.Snapshot{}, nil},
		"a conflict":              {policy.Decision{Reasons: []policy.Reason{failed, {Code: policy.MergeConflict, Outcome: policy.Hold}}}, facts.Snapshot{}, nil},
		"a workflow":              {policy.Decision{Reasons: []policy.Reason{failed}}, facts.Snapshot{Files: []string{".github/workflows/ci.yml"}}, nil},
		"a repair that fails":     {policy.Decision{Reasons: []policy.Reason{failed}}, facts.Snapshot{Repair: &facts.Repair{Current: true}}, []string{"this check failed: pytest"}},
		"a repair of nothing":     {policy.Decision{Reasons: []policy.Reason{failed}}, facts.Snapshot{Repair: &facts.Repair{}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if found := test.decision.Broken(test.snapshot); !slices.Equal(found, test.want) {
				t.Errorf("broken = %q", found)
			}
		})
	}
}

func TestARecordedRepairIsJudgedLikeTheBotsWork(t *testing.T) {
	t.Parallel()

	const own = 5151
	for name, test := range map[string]struct {
		change func(*facts.Snapshot)
		want   policy.Outcome
	}{
		"recorded":             {func(*facts.Snapshot) {}, policy.Merge},
		"not recorded":         {func(s *facts.Snapshot) { s.Repair = nil }, policy.NeedsPerson},
		"somebody else pushed": {func(s *facts.Snapshot) { s.Pushes[0].Actor.ID = strangerID }, policy.NeedsPerson},
		"the bot pushed":       {func(s *facts.Snapshot) { s.Pushes[0].Actor.ID = botID }, policy.NeedsPerson},
		"not signed":           {func(s *facts.Snapshot) { s.Commits[0].Verified = false }, policy.NeedsPerson},
		"a failed check":       {func(s *facts.Snapshot) { s.Checks[0].State = facts.CheckFailed }, policy.Hold},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodSnapshot()
			snapshot.Author.ID, snapshot.Commits[0].Author, snapshot.Pushes[0].Actor.ID = own, own, own
			snapshot.Repair = &facts.Repair{Number: 3, Current: true}
			test.change(&snapshot)
			if decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now); decision.Outcome != test.want {
				t.Errorf("%s: %v", decision.Outcome, decision.Reasons)
			}
		})
	}
}
