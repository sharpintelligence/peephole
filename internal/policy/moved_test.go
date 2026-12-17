package policy_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

// moved describes content that soaked while its tag moved on, and then edits it.
func moved(edit func(*facts.Release)) func(*facts.Snapshot) {
	return func(snapshot *facts.Snapshot) {
		release := &snapshot.Updates[0].Release
		release.Content, release.PublishedAt, release.ServedDigest = facts.ContentMoved, nil, "sha256:newer"
		release.Sightings = facts.Sightings{FirstSeenAt: now.Add(-8 * day), LastSeenAt: now.Add(-6 * day), MovedAt: now.Add(-5 * day)}
		edit(release)
	}
}

func fixes(severities ...facts.Severity) func(*facts.Release) {
	return func(release *facts.Release) {
		release.Successor.State = facts.ComparisonDone
		for _, severity := range severities {
			release.Successor.Fixed = append(release.Successor.Fixed, facts.Advisory{ID: "CVE-0000-" + string(severity), Severity: severity, Package: "openssl"})
		}
	}
}

func TestAMovedTagIsApprovedAndExplained(t *testing.T) {
	t.Parallel()

	const note = "registry.example/acme/web 1.2.4: the tag has moved on and no longer serves the pinned content, since 2026-05-15T12:00:00Z; peephole saw the registry serve it there from 2026-05-12T12:00:00Z to 2026-05-14T12:00:00Z"
	for name, edit := range map[string]func(*facts.Release){
		"nothing compares":          func(*facts.Release) {},
		"newer content fixes less":  fixes(facts.Low, facts.Moderate),
		"newer content fixes none":  fixes(),
		"replaced after a full day": func(r *facts.Release) { r.FirstSeenAt, r.MovedAt = now.Add(-8*day), now.Add(-7*day) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodSnapshot()
			moved(edit)(&snapshot)
			snapshot.Updates = append(snapshot.Updates, snapshot.Updates[0])
			decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
			if decision.Outcome != policy.Merge || len(decision.Notes) != 1 {
				t.Fatalf("outcome = %s because of %+v, notes %q", decision.Outcome, decision.Reasons, decision.Notes)
			}
			if name == "nothing compares" && decision.Notes[0] != note {
				t.Errorf("got  %s\nwant %s", decision.Notes[0], note)
			}
		})
	}
	if decision := parse(t, policyText).Evaluate(goodSnapshot(), goodVerdict(), now); len(decision.Notes) != 0 {
		t.Errorf("notes about a tag that did not move: %q", decision.Notes)
	}
}

func TestOnlySeriousFixesAreNamed(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	moved(fixes(facts.Moderate, facts.High, facts.Critical))(&snapshot)
	decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
	want := []policy.Reason{{Code: policy.SuccessorFixes, Outcome: policy.Hold, Detail: "registry.example/acme/web 1.2.4: the content the tag serves now fixes what the pinned content still has: " +
		"CVE-0000-critical (critical) in openssl, CVE-0000-high (high) in openssl"}}
	if !slices.Equal(decision.Reasons, want) {
		t.Errorf("reasons = %+v", decision.Reasons)
	}
}

func TestATagThatWentBackSaysWhenItLeft(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	moved(func(r *facts.Release) { r.WentBack, r.MovedAt = true, time.Time{} })(&snapshot)
	decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
	if len(decision.Notes) != 1 || !slices.Equal(codes(decision), []policy.Code{policy.TagWentBack}) || !strings.Contains(decision.Notes[0], "since 2026-05-14T12:00:00Z") {
		t.Errorf("notes = %q, reasons = %+v", decision.Notes, decision.Reasons)
	}
}
