package policy_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/version"
)

func TestANewerReleaseOfTheLineHoldsOnceItIsOlderThanTheSoak(t *testing.T) {
	t.Parallel()

	soaked, young := now.Add(-7*day), now.Add(-7*day+1)
	for name, test := range map[string]struct {
		newer  []facts.NewerTag
		detail string
	}{
		"none":                          {nil, ""},
		"always there":                  {[]facts.NewerTag{{Version: "1.2.5"}}, "registry.example/acme/web 1.2.4: the registry has the newer release 1.2.5, which was there when peephole first looked"},
		"appeared before the soak":      {[]facts.NewerTag{{Version: "1.2.5", AbsentAt: soaked}}, "the newer release 1.2.5, which appeared after 2026-"},
		"appeared since":                {[]facts.NewerTag{{Version: "1.2.5", AbsentAt: young}}, ""},
		"a young one above an old one":  {[]facts.NewerTag{{Version: "1.2.6", AbsentAt: young}, {Version: "1.2.5"}}, "the newer release 1.2.5"},
		"two old ones, the highest one": {[]facts.NewerTag{{Version: "1.2.6"}, {Version: "1.2.5"}}, "the newer release 1.2.6"},
	} {
		for _, kind := range []version.Kind{version.Patch, version.Digest} {
			snapshot := goodSnapshot()
			snapshot.Updates[0].Kind, snapshot.Updates[0].Release.Newer = kind, test.newer
			decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
			index := slices.IndexFunc(decision.Reasons, func(reason policy.Reason) bool { return reason.Code == policy.NewerRelease })
			if (index >= 0) != (test.detail != "") || index >= 0 && (decision.Outcome != policy.Hold || !strings.Contains(decision.Reasons[index].Detail, test.detail)) || index < 0 && decision.Outcome != policy.Merge {
				t.Errorf("%s, %s: %+v", name, kind, decision)
			}
			noted := slices.ContainsFunc(decision.Notes, func(note string) bool { return strings.Contains(note, "the newest release of this line is 1.2.") })
			if noted != (len(test.newer) > 0) {
				t.Errorf("%s: notes = %q", name, decision.Notes)
			}
		}
	}
}

func TestAListOfTagsThatIsMissingHolds(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(*facts.Update)
		holds  bool
	}{
		"a release":            {func(*facts.Update) {}, true},
		"with a suffix":        {func(u *facts.Update) { u.NewVersion = "1.2.4-alpine" }, true},
		"two numbers":          {func(u *facts.Update) { u.NewVersion = "18.6" }, true},
		"a date":               {func(u *facts.Update) { u.NewVersion = "22.04" }, false},
		"a name":               {func(u *facts.Update) { u.NewVersion = "trixie" }, false},
		"a chart":              {func(u *facts.Update) { u.Datasource = facts.Helm }, false},
		"registry unreachable": {func(u *facts.Update) { u.Release.Availability = facts.Unreachable }, false},
	} {
		snapshot := goodSnapshot()
		snapshot.Updates[0].Release.TagsListed = false
		test.change(&snapshot.Updates[0])
		decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
		if got := slices.ContainsFunc(decision.Reasons, func(reason policy.Reason) bool {
			return reason.Code == policy.TagsUnlisted && reason.Outcome == policy.Hold
		}); got != test.holds {
			t.Errorf("%s: %+v", name, decision.Reasons)
		}
	}
}
