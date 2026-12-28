package policy_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/version"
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
		"moved on": moved(func(*facts.Release) {}),
		"replaced after a full day": moved(func(r *facts.Release) {
			r.FirstSeenAt, r.LastSeenAt, r.MovedAt = now.Add(-8*day), now.Add(-7*day), now.Add(-7*day)
		}),
		"exactly soaked": moved(func(r *facts.Release) { r.FirstSeenAt = now.Add(-7 * day) }),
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

func TestAVersionThatWasGoneSoaksFromItsReturnAndSaysSo(t *testing.T) {
	t.Parallel()

	const note = "registry.example/acme/web 1.2.4: after it had served the pinned content, the registry did not have this version or could not serve that content for a time; nothing before %s counts, and the soak starts then"
	for name, test := range map[string]struct {
		returned time.Duration
		change   func(*facts.Release)
		outcome  policy.Outcome
		told     bool
	}{
		"back for a soak":              {7 * day, func(*facts.Release) {}, policy.Merge, true},
		"back for less":                {7*day - time.Second, func(*facts.Release) {}, policy.Hold, true},
		"back for less, pinned before": {day, func(r *facts.Release) { r.PinnedAt = now.Add(-30 * day) }, policy.Hold, true},
		"back for less, received before": {day, func(r *facts.Release) {
			r.PublishedAt, r.ReceivedAt = pointer(now.Add(-30*day)), pointer(now.Add(-30*day))
		}, policy.Hold, true},
		"back, then the tag moved on": {day, func(r *facts.Release) {
			r.Content, r.LastSeenAt, r.MovedAt = facts.ContentMoved, now.Add(-12*time.Hour), now.Add(-time.Hour)
		}, policy.Hold, true},
		"published after it was back": {8 * day, func(r *facts.Release) { r.PublishedAt = pointer(now.Add(-7 * day)) }, policy.Merge, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodSnapshot()
			release := &snapshot.Updates[0].Release
			release.PublishedAt = nil
			release.Sightings = facts.Sightings{FirstSeenAt: now.Add(-30 * day), LastSeenAt: now, ReturnedAt: now.Add(-test.returned), OtherAnswerAt: now.Add(-test.returned - day)}
			test.change(release)
			decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
			soaking := slices.ContainsFunc(decision.Reasons, func(reason policy.Reason) bool { return reason.Code == policy.Soaking })
			if decision.Outcome != test.outcome || soaking != (test.outcome == policy.Hold) || len(decision.Reasons) > 1 {
				t.Errorf("outcome = %s because of %+v", decision.Outcome, decision.Reasons)
			}
			if told := slices.Contains(decision.Notes, fmt.Sprintf(note, now.Add(-test.returned).Format(time.RFC3339))); told != test.told {
				t.Errorf("the return is told = %t in %q", told, decision.Notes)
			}
		})
	}
}

func TestAQuickReplacementSaysBothTimes(t *testing.T) {
	t.Parallel()

	for want, edit := range map[string]func(*facts.Release){
		"peephole first saw the pinned content at 2026-05-12T12:00:00Z and other content in its place at 2026-05-12T17:00:00Z, less than 24 hours later, which can mean that it was broken": func(r *facts.Release) {
			r.MovedAt = r.FirstSeenAt.Add(5 * time.Hour)
		},
		"peephole saw the pinned content only from 2026-05-12T12:00:00Z to 2026-05-12T13:00:00Z, not for 24 hours, and other content in its place at 2026-05-15T12:00:00Z, so it may have been replaced because it was broken": func(r *facts.Release) {
			r.LastSeenAt = r.FirstSeenAt.Add(time.Hour)
		},
	} {
		snapshot := goodSnapshot()
		moved(edit)(&snapshot)
		decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
		if !slices.Equal(decision.Reasons, []policy.Reason{{Code: policy.QuicklyReplaced, Outcome: policy.NeedsPerson, Detail: "registry.example/acme/web 1.2.4: " + want}}) {
			t.Errorf("reasons = %+v\nwant %s", decision.Reasons, want)
		}
	}
}

func TestOnlyDigestChangesNeedAKnownStart(t *testing.T) {
	t.Parallel()

	for kind, want := range map[version.Kind]int{version.Digest: 1, version.Patch: 0} {
		snapshot := goodSnapshot()
		snapshot.Updates[0].Kind, snapshot.Updates[0].Release.ReplacedUnseen = kind, true
		if decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now); decision.Outcome != policy.Merge || len(decision.Notes) != want {
			t.Errorf("%s: %s with notes %q", kind, decision.Outcome, decision.Notes)
		}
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

func TestANoteSaysThatNobodyLookedBesideAChart(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	snapshot.Updates = append(snapshot.Updates, facts.Update{Datasource: facts.Helm, Package: "web", NewVersion: "2.0.0", NotCompared: []string{"a.yaml cannot be used", "b.yaml cannot be used"}, ChartRemarks: []string{"a remark"}})
	want := "web 2.0.0: nobody looked for images that stayed at the old chart's default: a.yaml cannot be used; b.yaml cannot be used"
	if decision := parse(t, policyText).Evaluate(snapshot, nil, now); !slices.Contains(decision.Notes, want) || !slices.Contains(decision.Notes, "web 2.0.0: a remark") {
		t.Errorf("notes = %q", decision.Notes)
	}
}

func TestAStaleImageIsExplainedByWhatWasRead(t *testing.T) {
	t.Parallel()

	for of, want := range map[facts.DefaultOf]string{
		facts.DefaultTag:        "a.yaml:3 still has the image tag 1.0 beside the chart web; the chart's default image moved from 1.0 to 2.0",
		facts.DefaultAppVersion: "a.yaml:3 still has the image tag 1.0 beside the chart web; the chart names this image without a tag, and its appVersion moved from 1.0 to 2.0",
		facts.DefaultVersion:    "a.yaml:3 still has the image tag 1.0 beside the chart web; the chart names this image without a tag and has no appVersion, and its version moved from 1.0 to 2.0",
	} {
		snapshot := goodSnapshot()
		snapshot.Updates = append(snapshot.Updates, facts.Update{Datasource: facts.Helm, Package: "web", StaleImages: []facts.StaleImage{{Path: "a.yaml", Line: 3, Tag: "1.0", Of: of, Old: "1.0", New: "2.0"}}})
		if !slices.ContainsFunc(parse(t, policyText).Evaluate(snapshot, nil, now).Reasons, func(reason policy.Reason) bool { return reason.Code == policy.PinLeftBehind && reason.Detail == want }) {
			t.Errorf("%s is not explained", of)
		}
	}
}
