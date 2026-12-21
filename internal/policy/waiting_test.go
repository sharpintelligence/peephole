package policy_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func heldByNewer(decision policy.Decision) bool {
	return slices.ContainsFunc(decision.Reasons, func(reason policy.Reason) bool { return reason.Code == policy.NewerRelease })
}

func TestHowLongANewerReleaseIsThere(t *testing.T) {
	t.Parallel()

	ago := func(days time.Duration) time.Time { return now.Add(-days * day) }
	claimed := func(days time.Duration) *time.Time { at := ago(days); return &at }
	for name, test := range map[string]struct {
		newer facts.NewerTag
		holds bool
		says  string
	}{
		"dated two soaks ago":                  {facts.NewerTag{PublishedAt: claimed(14), TagDates: facts.TagDates{FirstSeenAt: ago(0)}}, true, "1.2.5, and its publisher dates it 20"},
		"dated since":                          {facts.NewerTag{PublishedAt: claimed(13), TagDates: facts.TagDates{FirstSeenAt: ago(0)}}, false, "1.2.5, and its publisher dates it 20"},
		"dated in the future":                  {facts.NewerTag{PublishedAt: claimed(-99), TagDates: facts.TagDates{FirstSeenAt: ago(14)}}, true, "which peephole first saw at 20"},
		"dated later than it was seen":         {facts.NewerTag{PublishedAt: claimed(2), TagDates: facts.TagDates{AbsentAt: ago(15), FirstSeenAt: ago(14)}}, true, "which peephole first saw at 20"},
		"dated older than the last list":       {facts.NewerTag{PublishedAt: claimed(30), TagDates: facts.TagDates{AbsentAt: ago(3), FirstSeenAt: ago(2)}}, false, "which appeared after 20"},
		"dated older, missing two soaks ago":   {facts.NewerTag{PublishedAt: claimed(30), TagDates: facts.TagDates{AbsentAt: ago(14), FirstSeenAt: ago(13)}}, true, "which appeared after 20"},
		"an older list without it":             {facts.NewerTag{PublishedAt: claimed(30), TagDates: facts.TagDates{AbsentAt: ago(2), FirstSeenAt: ago(14)}}, true, "which peephole first saw at 20"},
		"no date, missing until two soaks ago": {facts.NewerTag{TagDates: facts.TagDates{AbsentAt: ago(14), FirstSeenAt: ago(13)}}, true, "which appeared after 20"},
		"no date, missing since":               {facts.NewerTag{TagDates: facts.TagDates{AbsentAt: ago(13), FirstSeenAt: ago(1)}}, false, "which appeared after 20"},
		"no date, always there":                {facts.NewerTag{TagDates: facts.TagDates{FirstSeenAt: ago(0)}}, true, "which was there when peephole first looked"},
		"received since, always there":         {facts.NewerTag{UploadedAt: claimed(13), TagDates: facts.TagDates{FirstSeenAt: ago(0)}}, false, "1.2.5, which it received at 20"},
		"received two soaks ago, always there": {facts.NewerTag{UploadedAt: claimed(14), TagDates: facts.TagDates{FirstSeenAt: ago(0)}}, true, "1.2.5, which it received at 20"},
		"received after it was seen":           {facts.NewerTag{UploadedAt: claimed(2), TagDates: facts.TagDates{FirstSeenAt: ago(14)}}, true, "which peephole first saw at 20"},
		"received before the last list":        {facts.NewerTag{UploadedAt: claimed(30), TagDates: facts.TagDates{AbsentAt: ago(3), FirstSeenAt: ago(2)}}, false, "which appeared after 20"},
	} {
		snapshot := goodSnapshot()
		test.newer.Version = "1.2.5"
		snapshot.Updates[0].Release.Newer = []facts.NewerTag{test.newer}
		decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
		if held := heldByNewer(decision); held != test.holds || !slices.ContainsFunc(decision.Notes, func(note string) bool { return strings.Contains(note, test.says) }) {
			t.Errorf("%s: held = %t, notes %q", name, held, decision.Notes)
		}
	}
}

func TestTheWaitingTimeOfTheBot(t *testing.T) {
	t.Parallel()

	for setting, longest := range map[string]time.Duration{"": 14, "update_bot_waits: 0d": 7, "update_bot_waits: 3d": 10, "update_bot_waits: 30d": 37} {
		rules := parse(t, policyText+"\n"+setting+"\n")
		for age, want := range map[time.Duration]bool{longest*day - 1: false, longest * day: true} {
			snapshot := goodSnapshot()
			snapshot.Updates[0].Release.Newer = []facts.NewerTag{{Version: "1.2.5", TagDates: facts.TagDates{AbsentAt: now.Add(-age)}}}
			if held := heldByNewer(rules.Evaluate(snapshot, goodVerdict(), now)); held != want {
				t.Errorf("%q, %s old: held = %t", setting, age, held)
			}
		}
	}
	for _, setting := range []string{"-1h", "61d", "long"} {
		if _, err := policy.Parse([]byte(policyText + "\nupdate_bot_waits: " + setting + "\n")); err == nil {
			t.Errorf("%s was accepted", setting)
		}
	}
}

// TestABusyProjectIsNotHeldForGood follows a project with a patch release
// every few days, whose releases a bot proposes after a week. Every one of them
// has successors by the time it has soaked. An update that the bot leaves open
// is held in the end.
func TestABusyProjectIsNotHeldForGood(t *testing.T) {
	t.Parallel()

	const wait, releases = 7 * day, 40
	rules := parse(t, policyText)
	for _, rhythm := range []time.Duration{day, 3 * day, 5 * day, 8 * day} {
		for _, open := range []time.Duration{0, 8 * day} {
			released := now.Add(-wait - 7*day - open)
			var newer []facts.NewerTag
			for number := range releases {
				if at := released.Add(time.Duration(number+1) * rhythm); at.Before(now) {
					newer = append([]facts.NewerTag{{Version: "1.2.9", PublishedAt: &at, TagDates: facts.TagDates{FirstSeenAt: now}}}, newer...)
				}
			}
			snapshot := goodSnapshot()
			snapshot.Updates[0].Release.Newer = newer
			held := heldByNewer(rules.Evaluate(snapshot, goodVerdict(), now))
			if want := open > 0 && rhythm <= open; held != want || len(newer) == 0 {
				t.Errorf("a release every %s, open for %s more: held = %t with %d newer", rhythm, open, held, len(newer))
			}
		}
	}
}
