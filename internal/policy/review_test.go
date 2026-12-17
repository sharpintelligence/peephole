package policy_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/version"
)

func TestOnlyWaitingAndTheVerdictMayBeMissingForAReview(t *testing.T) {
	t.Parallel()

	soaking := func(s *facts.Snapshot) { s.Updates[0].Release.PublishedAt = nil }
	expired := goodVerdict()
	expired.ExpiresAt = now
	holding := goodVerdict()
	holding.Recommendation = review.Hold
	for _, test := range []struct {
		name    string
		change  func(*facts.Snapshot)
		verdict *review.Verdict
		want    bool
	}{
		{"everything passed", func(*facts.Snapshot) {}, nil, true},
		{"soaking", soaking, nil, true},
		{"verdict expired", soaking, expired, true},
		{"already reviewed", soaking, goodVerdict(), false},
		{"reviewer holds", func(*facts.Snapshot) {}, holding, false},
		{"check still running", func(s *facts.Snapshot) { s.Checks[0].State = facts.CheckPending }, nil, false},
		{"draft", func(s *facts.Snapshot) { s.Draft = true }, nil, false},
		{"not allowed", func(s *facts.Snapshot) { s.Updates[0].Kind = version.Major }, nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodSnapshot()
			test.change(&snapshot)
			decision := parse(t, policyText).Evaluate(snapshot, test.verdict, now)
			if got := decision.AwaitsReview(); got != test.want {
				t.Errorf("awaits review = %t, want %t: %v", got, test.want, codes(decision))
			}
		})
	}
}

func TestHoldsSecrets(t *testing.T) {
	t.Parallel()

	if !policy.HoldsSecrets("deploy/db.sops.yaml") || !policy.HoldsSecrets(".env") || policy.HoldsSecrets("deploy/web.yaml") {
		t.Error("secret paths are not told apart")
	}
}
