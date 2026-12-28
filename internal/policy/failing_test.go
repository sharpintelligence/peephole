package policy_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func TestAFailureNeedsAPersonOnlyAfterADay(t *testing.T) {
	t.Parallel()

	rules := parse(t, policyText)
	steps := func(count int) (failed []facts.FailedStep) {
		for range count {
			failed = append(failed, facts.FailedStep{Step: "registry lookup", Cause: "down"})
		}
		return failed
	}
	approved := rules.Evaluate(goodSnapshot(), goodVerdict(), now)
	approved.SearchedBase = "base"
	for name, test := range map[string]struct {
		before  policy.Decision
		failing facts.Failing
		added   int
	}{
		"nothing fails":              {approved, facts.Failing{}, 0},
		"for exactly a day":          {approved, facts.Failing{Since: now.Add(-day), Steps: steps(1)}, 0},
		"for longer":                 {approved, facts.Failing{Since: now.Add(-day - 1), Steps: steps(1)}, 1},
		"many steps":                 {approved, facts.Failing{Since: now.Add(-2 * day), Steps: steps(9)}, 6},
		"a hold":                     {rules.Evaluate(goodSnapshot(), nil, now), facts.Failing{Since: now.Add(-2 * day), Steps: steps(1)}, 1},
		"without any other decision": {rules.Unexamined(goodSnapshot().Subject, now), facts.Failing{Since: now.Add(-2 * day), Steps: steps(1)}, 1},
	} {
		after := test.before.WithLastingFailure(test.failing)
		reasons := after.Reasons[len(test.before.Reasons):]
		if len(reasons) != test.added {
			t.Errorf("%s: reasons = %+v", name, reasons)
			continue
		}
		if test.added == 0 {
			if after.Outcome != test.before.Outcome || after.ExpiresAt != test.before.ExpiresAt || after.SearchedBase != test.before.SearchedBase {
				t.Errorf("%s: %+v became %+v", name, test.before, after)
			}
			continue
		}
		if after.Outcome != policy.NeedsPerson || after.ExpiresAt != nil || after.SearchedBase != "" || after.AwaitsReview() || after.CodeOutcome != test.before.CodeOutcome {
			t.Errorf("%s: %+v", name, after)
		}
		since := "not once since " + test.failing.Since.UTC().Format("2006-01-02 15:04") + " UTC could peephole gather all facts of this commit. What fails: "
		if first, last := reasons[0], reasons[len(reasons)-1]; first.Code != policy.KeepsFailing || first.Detail != since+"registry lookup: down" || test.added > 1 && last.Detail != since+"4 more steps" {
			t.Errorf("%s: reasons = %+v", name, reasons)
		}
	}
}

// TestAListNobodyNeedsIsNoFailure has a registry whose list of tags cannot be
// read. That must not send an update to a person that it does not hold.
func TestAListNobodyNeedsIsNoFailure(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		edit func(*facts.Update)
		want []string
	}{
		"needed":            {func(*facts.Update) {}, []string{"push history", "list of tags for registry.example/acme/web 1.2.4"}},
		"the tag moves":     {func(update *facts.Update) { update.Release.TagMoves = true }, []string{"push history"}},
		"others chose it":   {func(update *facts.Update) { update.Indirect = true }, []string{"push history"}},
		"it did not answer": {func(update *facts.Update) { update.Release.Availability = facts.Unreachable }, []string{"push history"}},
		"it gives no list":  {func(update *facts.Update) { update.Release.ListFailure = "" }, []string{"push history"}},
	} {
		snapshot := goodSnapshot()
		snapshot.FailedSteps = []facts.FailedStep{{Step: "push history", Cause: "down"}}
		release := &snapshot.Updates[0].Release
		release.TagsListed, release.TagsUnlisted, release.ListFailure = false, "it took too long", "list the tags: down"
		test.edit(&snapshot.Updates[0])
		rules := parse(t, policyText)
		var got []string
		for _, failed := range rules.FailedSteps(snapshot, now) {
			got = append(got, failed.Step)
		}
		if !slices.Equal(got, test.want) || len(snapshot.FailedSteps) != 1 {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
		holds := slices.ContainsFunc(rules.Evaluate(snapshot, goodVerdict(), now).Reasons, func(reason policy.Reason) bool {
			return reason.Code == policy.TagsUnlisted && strings.Contains(reason.Detail, "it took too long")
		})
		if holds != (len(got) > 1) && name != "it gives no list" {
			t.Errorf("%s: held = %t", name, holds)
		}
	}
}

// TestOnlyAScanWithOldDataIsAFailureOfItsOwn leaves a missing scan to the step
// that did not get it, and one that can never work to scan-impossible.
func TestOnlyAScanWithOldDataIsAFailureOfItsOwn(t *testing.T) {
	t.Parallel()

	outdated := []facts.FailedStep{{Step: "vulnerability data for registry.example/acme/web 1.2.4", Cause: "the advisory data is older than the policy allows"}}
	for name, test := range map[string]struct {
		edit func(*facts.Snapshot)
		want []facts.FailedStep
	}{
		"as old as allowed": {func(s *facts.Snapshot) { s.Advisories.Updates[0].DataFrom = now.Add(-5 * day) }, nil},
		"too old":           {func(s *facts.Snapshot) { s.Advisories.Updates[0].DataFrom = now.Add(-5*day - time.Second) }, outdated},
		"no scan":           {func(s *facts.Snapshot) { s.Advisories = nil }, nil},
		"unfinished":        {func(s *facts.Snapshot) { s.Advisories.Updates[0].Unscanned = "not finished" }, nil},
		"impossible": {func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Unscanned, s.Advisories.Updates[0].Final = "no package", true
		}, nil},
	} {
		snapshot := goodSnapshot()
		test.edit(&snapshot)
		if got := parse(t, policyText).FailedSteps(snapshot, now); !slices.Equal(got, test.want) {
			t.Errorf("%s: %+v, want %+v", name, got, test.want)
		}
	}
}

func TestTheLimitIsADay(t *testing.T) {
	t.Parallel()

	if policy.FailuresPass != 24*time.Hour {
		t.Errorf("limit = %s", policy.FailuresPass)
	}
}
