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

func TestAMovedTagIsApprovedAndExplained(t *testing.T) {
	t.Parallel()

	const note = "registry.example/acme/web 1.2.4: the tag has moved on and no longer serves the pinned content, since 2026-05-15T12:00:00Z; peephole saw the registry serve it there from 2026-05-12T12:00:00Z to 2026-05-14T12:00:00Z"
	for name, change := range map[string]func(*facts.Snapshot){
		"moved on":                  moved(func(*facts.Release) {}),
		"replaced after a full day": moved(func(r *facts.Release) { r.FirstSeenAt, r.MovedAt = now.Add(-8*day), now.Add(-7*day) }),
		"exactly soaked":            moved(func(r *facts.Release) { r.FirstSeenAt = now.Add(-7 * day) }),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodSnapshot()
			change(&snapshot)
			snapshot.Updates = append(snapshot.Updates, snapshot.Updates[0])
			decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
			if decision.Outcome != policy.Merge || len(decision.Notes) != 1 {
				t.Fatalf("outcome = %s because of %+v, notes %q", decision.Outcome, decision.Reasons, decision.Notes)
			}
			if name == "moved on" && decision.Notes[0] != note {
				t.Errorf("got  %s\nwant %s", decision.Notes[0], note)
			}
		})
	}
	if decision := parse(t, policyText).Evaluate(goodSnapshot(), goodVerdict(), now); len(decision.Notes) != 0 {
		t.Errorf("notes about a tag that did not move: %q", decision.Notes)
	}
}

func TestAQuickReplacementSaysBothTimes(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	moved(func(r *facts.Release) { r.MovedAt = r.FirstSeenAt.Add(5 * time.Hour) })(&snapshot)
	decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
	want := []policy.Reason{{Code: policy.QuicklyReplaced, Outcome: policy.NeedsPerson, Detail: "registry.example/acme/web 1.2.4: peephole first saw the pinned content at 2026-05-12T12:00:00Z " +
		"and other content in its place at 2026-05-12T17:00:00Z, less than 24 hours later, which can mean that it was broken"}}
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
