package policy_test

import (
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
		snapshot.Advisories.Successors = []facts.UpdateAdvisories{{Update: snapshot.Updates[0].FromSuccessor().Key(), Scanner: "test", ScannedAt: now, DataFrom: now}}
	}
}

// compared is moved with an edited comparison of both contents.
func compared(edit func(*facts.AdvisoryReport)) func(*facts.Snapshot) {
	return func(snapshot *facts.Snapshot) {
		moved(func(*facts.Release) {})(snapshot)
		edit(snapshot.Advisories)
	}
}

func TestAMovedTagIsApprovedAndExplained(t *testing.T) {
	t.Parallel()

	const note = "registry.example/acme/web 1.2.4: the tag has moved on and no longer serves the pinned content, since 2026-05-15T12:00:00Z; peephole saw the registry serve it there from 2026-05-12T12:00:00Z to 2026-05-14T12:00:00Z"
	for name, change := range map[string]func(*facts.Snapshot){
		"nothing differs":           moved(func(*facts.Release) {}),
		"replaced after a full day": moved(func(r *facts.Release) { r.FirstSeenAt, r.MovedAt = now.Add(-8*day), now.Add(-7*day) }),
		"exactly soaked":            moved(func(r *facts.Release) { r.FirstSeenAt = now.Add(-7 * day) }),
		"newer content is worse": compared(func(s *facts.AdvisoryReport) {
			s.Successors[0].Balances = []facts.Balance{{Platform: "linux/amd64", Before: facts.Counts{Critical: 1}, After: facts.Counts{High: 9}}}
		}),
		"newer content is no better": compared(func(s *facts.AdvisoryReport) {
			s.Successors[0].Balances = []facts.Balance{{Platform: "linux/amd64", Before: facts.Counts{High: 2}, After: facts.Counts{High: 2}, New: facts.Counts{High: 1}}}
			s.Successors[0].Introduced = []facts.Advisory{{ID: "CVE-0000-0004", Severity: facts.High, Package: "web"}}
		}),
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
			if name == "nothing differs" && decision.Notes[0] != note {
				t.Errorf("got  %s\nwant %s", decision.Notes[0], note)
			}
		})
	}
	if decision := parse(t, policyText).Evaluate(goodSnapshot(), goodVerdict(), now); len(decision.Notes) != 0 {
		t.Errorf("notes about a tag that did not move: %q", decision.Notes)
	}
}

func TestWhyNewerContentIsBetter(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	compared(func(s *facts.AdvisoryReport) {
		s.Successors[0].Balances = []facts.Balance{{Platform: "linux/amd64", Before: facts.Counts{High: 5}, After: facts.Counts{Critical: 1, High: 2}}}
		s.Successors[0].Introduced = []facts.Advisory{{ID: "CVE-0000-0003", Severity: facts.High, Exploited: true, Package: "deb:openssl"}}
	})(&snapshot)
	decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
	want := []policy.Reason{
		{Code: policy.SuccessorBetter, Outcome: policy.Hold, Detail: "registry.example/acme/web 1.2.4: the content the tag serves now fixes CVE-0000-0003 (high, known to be exploited) in deb:openssl"},
		{Code: policy.SuccessorBetter, Outcome: policy.Hold, Detail: "registry.example/acme/web 1.2.4: the content the tag serves now is better: 0 critical and 5 high vulnerabilities, the pinned content has 1 and 2 (linux/amd64)"},
	}
	if !slices.Equal(decision.Reasons, want) {
		t.Errorf("reasons = %+v", decision.Reasons)
	}
}

// TestOnlyContentThatCouldMergeIsCompared keeps the number of scans small.
func TestOnlyContentThatCouldMergeIsCompared(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(*facts.Release)
		kind   version.Kind
		want   bool
	}{
		"soaked":                 {func(*facts.Release) {}, version.Patch, true},
		"no rule allows it":      {func(*facts.Release) {}, version.Major, false},
		"still served":           {func(r *facts.Release) { r.Content = facts.ContentMatches }, version.Patch, false},
		"never seen":             {func(r *facts.Release) { r.Content = facts.ContentDiffers }, version.Patch, false},
		"soaking":                {func(r *facts.Release) { r.FirstSeenAt = now.Add(-7*day + time.Second) }, version.Patch, false},
		"gone":                   {func(r *facts.Release) { r.Gone = "gone" }, version.Patch, false},
		"withdrawn":              {func(r *facts.Release) { r.WentBack = true }, version.Patch, false},
		"replaced within a day":  {func(r *facts.Release) { r.MovedAt = r.FirstSeenAt.Add(time.Hour) }, version.Patch, false},
		"first sighting unknown": {func(r *facts.Release) { r.FirstSeenAt = time.Time{} }, version.Patch, false},
	} {
		snapshot := goodSnapshot()
		moved(test.change)(&snapshot)
		snapshot.Updates[0].Kind = test.kind
		if got := parse(t, policyText).WantsSuccessorScan("acme/shop", snapshot.Updates[0], now); got != test.want {
			t.Errorf("%s: wanted = %t", name, got)
		}
		snapshot.Advisories.Successors = nil
		decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
		if got := slices.Contains(codes(decision), policy.SuccessorUnscanned); got != test.want {
			t.Errorf("%s: missed = %t", name, got)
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
