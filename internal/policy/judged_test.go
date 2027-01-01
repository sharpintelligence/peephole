package policy_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/version"
)

const judgedText = policyText + "reviewers_judge_unread_changes:\n  - {repository: Acme/Shop, deploys_nothing: true}\n"

func unreadSnapshot() facts.Snapshot {
	snapshot := goodSnapshot()
	snapshot.Updates, snapshot.Advisories = nil, nil
	snapshot.Files = []string{"uv.lock"}
	snapshot.Unexpected = []facts.Line{{Path: "uv.lock", Text: "(file modified)"}}
	snapshot.Pushes[0].At = now.Add(-15 * day)
	return snapshot
}

func judgedVerdict(reply review.Reply) *review.Verdict {
	verdict := goodVerdict()
	verdict.Report = &review.Report{Answers: map[review.Question]review.Answer{review.UnreadChanges: {Reply: reply, Claims: []review.Claim{{Text: "Only httpx moved.", Sources: []string{"uv.lock:11"}}}}}}
	return verdict
}

func TestAReviewerDecidesWhatCodeDoesNotRecognise(t *testing.T) {
	t.Parallel()

	holding := judgedVerdict(review.Yes)
	holding.Recommendation = review.Hold
	for name, test := range map[string]struct {
		policy  string
		change  func(*facts.Snapshot)
		verdict *review.Verdict
		outcome policy.Outcome
		awaits  bool
	}{
		"not switched on":           {policyText, nil, nil, policy.NeedsPerson, false},
		"no verdict yet":            {judgedText, nil, nil, policy.Hold, true},
		"approved":                  {judgedText, nil, judgedVerdict(review.No), policy.Merge, false},
		"approved, not switched on": {policyText, nil, judgedVerdict(review.No), policy.NeedsPerson, false},
		"objection":                 {judgedText, nil, holding, policy.Hold, false},
		"approved without question": {judgedText, nil, goodVerdict(), policy.NeedsPerson, false},
		"another commit": {judgedText, func(s *facts.Snapshot) {
			s.Subject.HeadSHA = strings.Repeat("2", 40)
			s.Pushes[0].After = s.Subject.HeadSHA
		}, judgedVerdict(review.No), policy.Hold, true},
		"proposed a week ago":            {judgedText, func(s *facts.Snapshot) { s.Pushes[0].At = now.Add(-7 * day) }, judgedVerdict(review.No), policy.Hold, false},
		"failed check":                   {judgedText, func(s *facts.Snapshot) { s.Checks[0].State = facts.CheckFailed }, judgedVerdict(review.No), policy.Hold, false},
		"secret":                         {judgedText, func(s *facts.Snapshot) { s.SecretFiles = []string{"uv.lock"} }, judgedVerdict(review.No), policy.NeedsPerson, false},
		"path for people":                {judgedText, func(s *facts.Snapshot) { s.Files = append(s.Files, "deploy/payments/a.yaml") }, judgedVerdict(review.No), policy.NeedsPerson, false},
		"renamed from a path for people": {judgedText, func(s *facts.Snapshot) { s.Files = []string{"deploy/other/a.yaml", "deploy/payments/a.yaml"} }, judgedVerdict(review.No), policy.NeedsPerson, false},
		"foreign push":                   {judgedText, func(s *facts.Snapshot) { s.Pushes[0].Actor.ID = strangerID }, judgedVerdict(review.No), policy.NeedsPerson, false},
		"no rule":                        {judgedText, func(s *facts.Snapshot) { *s = goodSnapshot(); s.Updates[0].Kind = version.Major }, judgedVerdict(review.No), policy.Merge, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := unreadSnapshot()
			if test.change != nil {
				test.change(&snapshot)
			}
			decision := parse(t, test.policy).Evaluate(snapshot, test.verdict, now)
			if decision.Outcome != test.outcome || decision.AwaitsReview() != test.awaits {
				t.Errorf("%s, awaits review %t: %v", decision.Outcome, decision.AwaitsReview(), decision.Reasons)
			}
			if told := slices.ContainsFunc(decision.Notes, func(note string) bool { return strings.HasPrefix(note, "the reviewer judged what code could not: ") }); decision.Outcome == policy.Merge && !told {
				t.Errorf("notes = %q", decision.Notes)
			}
		})
	}
}

func TestNothingHasToBeRolledBackWhereNothingIsDeployed(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]bool{judgedText: true, strings.Replace(judgedText, "deploys_nothing: true", "deploys_nothing: false", 1): false} {
		snapshot := unreadSnapshot()
		parse(t, text).SettleRollback(&snapshot)
		if got := snapshot.Rollback.CanRollBack(); got != want {
			t.Errorf("can roll back = %t, want %t", got, want)
		}
	}
}

func TestRepositoriesForReviewersAreChecked(t *testing.T) {
	t.Parallel()

	for _, entries := range []string{"  - {repository: shop}\n", "  - {repository: acme/a}\n  - {repository: ACME/a}\n"} {
		if _, err := policy.Parse([]byte(policyText + "reviewers_judge_unread_changes:\n" + entries)); err == nil {
			t.Errorf("accepted %s", entries)
		}
	}
}
