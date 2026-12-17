package policy_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const (
	renovateID      = 29139614
	waitingContext  = "renovate/stability-days"
	ignoredStatuses = "ignored_statuses:\n  - {context: renovate/stability-days, set_by: {id: 29139614, login: \"renovate[bot]\"}}\n"
)

func withStatus(state facts.CheckState, creator int64, context string) func(*facts.Snapshot) {
	return func(s *facts.Snapshot) {
		s.Checks = append(s.Checks, facts.Check{Name: context, State: state, CreatorID: creator})
	}
}

func TestAStatusTheBotSetsAndThePolicyNamesDoesNotHoldWhilePending(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	withStatus(facts.CheckPending, renovateID, waitingContext)(&snapshot)
	decision := parse(t, policyText+ignoredStatuses).Evaluate(snapshot, goodVerdict(), now)
	if decision.Outcome != policy.Merge || len(decision.Reasons) != 0 {
		t.Fatalf("decision = %+v", decision)
	}
	if !slices.ContainsFunc(decision.Notes, func(note string) bool {
		return strings.Contains(note, waitingContext) && strings.Contains(note, "renovate[bot]") && strings.Contains(note, "pending")
	}) {
		t.Errorf("the decision does not say what it ignored: %q", decision.Notes)
	}
}

func TestAStatusIsOnlyIgnoredWhenEveryConditionHolds(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name   string
		policy string
		change func(*facts.Snapshot)
		code   policy.Code
	}{
		{"not configured", policyText, withStatus(facts.CheckPending, renovateID, waitingContext), policy.CheckPending},
		{"failed", policyText + ignoredStatuses, withStatus(facts.CheckFailed, renovateID, waitingContext), policy.CheckFailed},
		{"set by nobody known", policyText + ignoredStatuses, withStatus(facts.CheckPending, 0, waitingContext), policy.CheckPending},
		{"set by another account", policyText + ignoredStatuses, withStatus(facts.CheckPending, strangerID, waitingContext), policy.CheckPending},
		{"another context", policyText + ignoredStatuses, withStatus(facts.CheckPending, renovateID, "renovate/other"), policy.CheckPending},
		{"a context that only starts the same", policyText + ignoredStatuses, withStatus(facts.CheckPending, renovateID, waitingContext+"-2"), policy.CheckPending},
		{"another case", policyText + ignoredStatuses, withStatus(facts.CheckPending, renovateID, "Renovate/Stability-Days"), policy.CheckPending},
	} {
		snapshot := goodSnapshot()
		test.change(&snapshot)
		decision := parse(t, test.policy).Evaluate(snapshot, goodVerdict(), now)
		if decision.Outcome == policy.Merge || !slices.Contains(codes(decision), test.code) || len(decision.Notes) > 0 && strings.Contains(strings.Join(decision.Notes, " "), "pending") {
			t.Errorf("%s: %+v", test.name, decision)
		}
	}
}

func TestAnotherAccountCannotHideBehindTheBotsContext(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	withStatus(facts.CheckPending, renovateID, waitingContext)(&snapshot)
	withStatus(facts.CheckPending, strangerID, waitingContext)(&snapshot)
	if decision := parse(t, policyText+ignoredStatuses).Evaluate(snapshot, goodVerdict(), now); decision.Outcome == policy.Merge {
		t.Errorf("decision = %+v", decision)
	}
}

func TestOnlyTheStatusItselfIsIgnoredNotOthersThatArePending(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	withStatus(facts.CheckPending, renovateID, waitingContext)(&snapshot)
	withStatus(facts.CheckPending, renovateID, "something-else")(&snapshot)
	decision := parse(t, policyText+ignoredStatuses).Evaluate(snapshot, goodVerdict(), now)
	if decision.Outcome == policy.Merge || len(decision.Reasons) != 1 || decision.Reasons[0].Detail != "something-else" {
		t.Errorf("decision = %+v", decision)
	}
}

func TestARequiredCheckCanNeverBeIgnored(t *testing.T) {
	t.Parallel()

	for _, context := range []string{"test", "images"} {
		text := policyText + "ignored_statuses:\n  - {context: " + context + ", set_by: {id: 29139614, login: \"renovate[bot]\"}}\n"
		if _, err := policy.Parse([]byte(text)); !errors.Is(err, policy.ErrInvalid) || !strings.Contains(err.Error(), "required check") {
			t.Errorf("%s: error = %v", context, err)
		}
	}
}

func TestIgnoredStatusesNeedEverythingToBeNamed(t *testing.T) {
	t.Parallel()

	for name, entry := range map[string]string{
		"no context":    "{set_by: {id: 29139614, login: \"renovate[bot]\"}}",
		"no account":    "{context: renovate/stability-days}",
		"no id":         "{context: renovate/stability-days, set_by: {login: \"renovate[bot]\"}}",
		"no login":      "{context: renovate/stability-days, set_by: {id: 29139614}}",
		"a pattern":     "{context: \"renovate/*\", set_by: {id: 29139614, login: \"renovate[bot]\"}}",
		"unknown field": "{context: renovate/stability-days, set_by: {id: 29139614, login: \"renovate[bot]\"}, state: failure}",
	} {
		text := policyText + "ignored_statuses:\n  - " + entry + "\n"
		if _, err := policy.Parse([]byte(text)); !errors.Is(err, policy.ErrInvalid) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
	twice := policyText + ignoredStatuses + "  - {context: renovate/stability-days, set_by: {id: 1, login: other}}\n"
	if _, err := policy.Parse([]byte(twice)); !errors.Is(err, policy.ErrInvalid) || !strings.Contains(err.Error(), "twice") {
		t.Errorf("duplicate: error = %v", err)
	}
}
