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

func TestANewerReleaseOfTheLineHoldsOnceItIsOlderThanTwoSoaks(t *testing.T) {
	t.Parallel()

	soaked, young := now.Add(-14*day), now.Add(-14*day+1)
	for name, test := range map[string]struct {
		newer  []facts.NewerTag
		detail string
	}{
		"none":                          {nil, ""},
		"always there":                  {[]facts.NewerTag{{Version: "1.2.5"}}, "registry.example/acme/web 1.2.4: the registry also lists 1.2.5, which was there when peephole first looked"},
		"appeared two soaks ago":        {[]facts.NewerTag{{Version: "1.2.5", TagDates: facts.TagDates{AbsentAt: soaked}}}, "the registry also lists 1.2.5, which appeared after 2026-"},
		"appeared since":                {[]facts.NewerTag{{Version: "1.2.5", TagDates: facts.TagDates{AbsentAt: young}}}, ""},
		"a young one above an old one":  {[]facts.NewerTag{{Version: "1.2.6", TagDates: facts.TagDates{AbsentAt: young}}, {Version: "1.2.5"}}, "the registry also lists 1.2.5,"},
		"two old ones, the highest one": {[]facts.NewerTag{{Version: "1.2.6"}, {Version: "1.2.5"}}, "the registry also lists 1.2.6,"},
	} {
		for _, kind := range []version.Kind{version.Patch, version.Digest} {
			snapshot := goodSnapshot()
			snapshot.Updates[0].Kind, snapshot.Updates[0].Release.Newer = kind, test.newer
			decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
			index := slices.IndexFunc(decision.Reasons, func(reason policy.Reason) bool { return reason.Code == policy.NewerRelease })
			if (index >= 0) != (test.detail != "") || index >= 0 && (decision.Outcome != policy.Hold || !strings.Contains(decision.Reasons[index].Detail, test.detail)) || index < 0 && decision.Outcome != policy.Merge {
				t.Errorf("%s, %s: %+v", name, kind, decision)
			}
			noted := slices.ContainsFunc(decision.Notes, func(note string) bool { return strings.Contains(note, "the registry also lists 1.2.") })
			if noted != (len(test.newer) > 0) {
				t.Errorf("%s: notes = %q", name, decision.Notes)
			}
		}
	}
}

func TestAReleaseWithOtherNumbersInTheSuffixHoldsLikeOneOfTheLine(t *testing.T) {
	t.Parallel()

	const (
		otherNumbers = "; its suffix has other numbers than 1.2.3-alpine3.22, no release with exactly that suffix is as high, and an update bot that keeps the suffix will not propose it"
		ofTheLine    = "1.2.4-alpine3.22"
	)
	soaked, young := facts.TagDates{FirstSeenAt: now.Add(-14 * day)}, facts.TagDates{AbsentAt: now.Add(-14*day + 1)}
	seenSince, listedBefore := facts.TagDates{FirstSeenAt: now.Add(-14*day + 1)}, facts.TagDates{AbsentAt: now.Add(-30 * day), FirstSeenAt: now.Add(-time.Minute)}
	says := func(text, tag string) bool {
		since := "which was there when peephole first looked"
		switch tag {
		case ofTheLine:
			since = "which "
		case "1.2.4-alpine3.24":
			since = "which peephole first saw at " + now.Add(-14*day).UTC().Format(time.RFC3339)
		case "1.2.5-alpine3.24", "1.2.6-alpine3.23":
			since = "which peephole first saw at "
		}
		return strings.HasPrefix(text, "registry.example/acme/web 1.2.3-alpine3.22: the registry also lists "+tag+", "+since) && strings.HasSuffix(text, otherNumbers) == (tag != ofTheLine)
	}
	for name, test := range map[string]struct {
		newer       []facts.NewerTag
		held, noted string
	}{
		"never dated":                    {[]facts.NewerTag{{Version: "1.2.4-alpine3.23", OtherSuffix: true}}, "1.2.4-alpine3.23", "1.2.4-alpine3.23"},
		"first seen two soaks ago":       {[]facts.NewerTag{{Version: "1.2.4-alpine3.24", OtherSuffix: true, TagDates: soaked}}, "1.2.4-alpine3.24", "1.2.4-alpine3.24"},
		"first seen since":               {[]facts.NewerTag{{Version: "1.2.5-alpine3.24", OtherSuffix: true, TagDates: seenSince}}, "", "1.2.5-alpine3.24"},
		"its line was listed long ago":   {[]facts.NewerTag{{Version: "1.2.6-alpine3.23", OtherSuffix: true, TagDates: listedBefore}}, "", "1.2.6-alpine3.23"},
		"behind an old one of the line":  {[]facts.NewerTag{{Version: ofTheLine}, {Version: "1.2.5-alpine3.23", OtherSuffix: true}}, ofTheLine, ofTheLine},
		"behind a young one of the line": {[]facts.NewerTag{{Version: ofTheLine, TagDates: young}, {Version: "1.2.5-alpine3.23", OtherSuffix: true}}, "1.2.5-alpine3.23", ofTheLine},
		"a young one above an old one":   {[]facts.NewerTag{{Version: "1.2.5-alpine3.24", OtherSuffix: true, TagDates: seenSince}, {Version: "1.2.4-alpine3.23", OtherSuffix: true}}, "1.2.4-alpine3.23", "1.2.5-alpine3.24"},
	} {
		for _, kind := range []version.Kind{version.Minor, version.Digest} {
			snapshot := goodSnapshot()
			update := &snapshot.Updates[0]
			update.OldVersion, update.NewVersion, update.Kind, update.Release.Newer = "1.2.2-alpine3.22", "1.2.3-alpine3.22", kind, test.newer
			scanned(&snapshot)
			decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
			index := slices.IndexFunc(decision.Reasons, func(reason policy.Reason) bool { return reason.Code == policy.NewerRelease })
			if held := index >= 0; held != (test.held != "") || held && (decision.Outcome != policy.Hold || !says(decision.Reasons[index].Detail, test.held)) || !held && decision.Outcome != policy.Merge {
				t.Errorf("%s, %s: %+v", name, kind, decision)
			}
			if len(decision.Notes) != 1 || !says(decision.Notes[0], test.noted) {
				t.Errorf("%s, %s: notes = %q", name, kind, decision.Notes)
			}
		}
	}
	snapshot := goodSnapshot()
	update := &snapshot.Updates[0]
	update.OldVersion, update.NewVersion, update.Release.Newer = "17.9-alpine3.22", "17.10-alpine3.22", []facts.NewerTag{{Version: "17.12-alpine3.23", OtherSuffix: true}}
	scanned(&snapshot)
	const twoNumbers = "registry.example/acme/web 17.10-alpine3.22: the registry also lists 17.12-alpine3.23, which was there when peephole first looked; its suffix has other numbers than 17.10-alpine3.22, no release with exactly that suffix is as high, and an update bot that keeps the suffix will not propose it, and nothing shows that 17.10-alpine3.22 moves; if it does, name the image in two_number_tags_move"
	if decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now); !slices.ContainsFunc(decision.Reasons, func(reason policy.Reason) bool {
		return reason.Code == policy.NewerRelease && reason.Outcome == policy.Hold && reason.Detail == twoNumbers
	}) {
		t.Errorf("two numbers: %+v", decision.Reasons)
	}
	rules := parse(t, policyText+"\ntwo_number_tags_move: [\"registry.example/acme/*\"]\n")
	rules.SettleTags(&snapshot)
	if decision := rules.Evaluate(snapshot, goodVerdict(), now); slices.Contains(codes(decision), policy.NewerRelease) || len(decision.Notes) != 0 {
		t.Errorf("two numbers that the operator calls moving: %+v", decision)
	}
}

func TestALaterBuildOfTheSameReleaseHoldsLikeAReleaseWithOtherNumbers(t *testing.T) {
	t.Parallel()

	const bot = ", and an update bot that keeps the suffix will not propose it"
	soaked, seenSince := facts.TagDates{FirstSeenAt: now.Add(-14 * day)}, facts.TagDates{FirstSeenAt: now.Add(-14*day + 1)}
	for name, test := range map[string]struct {
		pinned string
		newer  facts.NewerTag
		held   bool
		says   string
	}{
		"a later build, never dated":         {"1.2.3-r5", facts.NewerTag{Version: "1.2.3-r6", OtherSuffix: true}, true, "the registry also lists 1.2.3-r6, which was there when peephole first looked; it is a later build of the same release as 1.2.3-r5" + bot},
		"a later build seen for two soaks":   {"v1.30.2-k3s1", facts.NewerTag{Version: "v1.30.2-k3s2", OtherSuffix: true, TagDates: soaked}, true, "; it is a later build of the same release as v1.30.2-k3s1" + bot},
		"a later build seen since":           {"v1.30.2-rke2r1", facts.NewerTag{Version: "v1.30.2-rke2r2", OtherSuffix: true, TagDates: seenSince}, false, "; it is a later build of the same release as v1.30.2-rke2r1" + bot},
		"a higher release that starts again": {"1.2.3-r5", facts.NewerTag{Version: "1.2.4-r0", OtherSuffix: true}, true, "; its suffix has other numbers than 1.2.3-r5, no release with exactly that suffix is as high" + bot},
	} {
		snapshot := goodSnapshot()
		update := &snapshot.Updates[0]
		update.OldVersion, update.NewVersion, update.Kind, update.Release.Newer = test.pinned, test.pinned, version.Digest, []facts.NewerTag{test.newer}
		scanned(&snapshot)
		decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
		index := slices.IndexFunc(decision.Reasons, func(reason policy.Reason) bool { return reason.Code == policy.NewerRelease })
		if held := index >= 0; held != test.held || held && (decision.Outcome != policy.Hold || !strings.HasSuffix(decision.Reasons[index].Detail, test.says)) || !held && decision.Outcome != policy.Merge {
			t.Errorf("%s: %+v", name, decision)
		}
		if len(decision.Notes) != 1 || !strings.HasSuffix(decision.Notes[0], test.says) {
			t.Errorf("%s: notes = %q", name, decision.Notes)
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
		"an action":            {func(u *facts.Update) { u.Datasource = facts.GitHubActions }, true},
		"a module":             {func(u *facts.Update) { u.Datasource, u.NewVersion = facts.Go, "v1.2.4" }, true},
		"a module, no tag":     {func(u *facts.Update) { u.Datasource, u.NewVersion = facts.Go, "v0.0.0-20260501000000-0123456789ab" }, false},
		"a chart":              {func(u *facts.Update) { u.Datasource = facts.Helm }, false},
		"it moves":             {func(u *facts.Update) { u.NewVersion, u.Release.TagMoves = "18.6", true }, false},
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

// TestAPinWithAZeroInFrontOfANumberIsNotCheckedForANewerRelease has image
// tags that count months and no releases. Nothing lists their tags, so no
// newer release and no missing list holds them.
func TestAPinWithAZeroInFrontOfANumberIsNotCheckedForANewerRelease(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		before, pinned string
		checked        bool
	}{
		{"2026.05.1", "2026.05.2", false},
		{"v2026.05.1-alpine", "v2026.05.2-alpine", false},
		{"22.04", "22.04", false},
		{"1.02.3", "1.02.4", false},
		{"2026.5.1", "2026.5.2", true},
		{"2026.10.1", "2026.10.2", true},
	} {
		for _, listed := range []bool{true, false} {
			snapshot := goodSnapshot()
			update := &snapshot.Updates[0]
			update.OldVersion, update.NewVersion, update.Kind, update.Release.TagsListed = test.before, test.pinned, version.Classify(test.before, test.pinned), listed
			scanned(&snapshot)
			if update.NamesRelease() != test.checked {
				t.Errorf("%s names a release: %t", test.pinned, !test.checked)
			}
			decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
			if held := slices.Contains(codes(decision), policy.TagsUnlisted); held != (test.checked && !listed) || !held && decision.Outcome != policy.Merge {
				t.Errorf("%s, listed %t: %+v", test.pinned, listed, decision)
			}
		}
	}
}

// TestModulesThatNobodyChoseHere has modules whose version says nothing about
// whether the repository is behind.
func TestModulesThatNobodyChoseHere(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		rules  string
		change func(*facts.Update)
		want   []policy.Code
	}{
		"required here":                 {moduleRules, func(*facts.Update) {}, []policy.Code{policy.NewerRelease}},
		"required by others":            {moduleRules, func(u *facts.Update) { u.Indirect = true }, nil},
		"required by others, no list":   {moduleRules, func(u *facts.Update) { u.Indirect, u.Release.TagsListed, u.Release.Newer = true, false, nil }, nil},
		"raised by another":             {moduleRules, func(u *facts.Update) { u.Raised = true }, nil},
		"raised by another, no list":    {moduleRules, func(u *facts.Update) { u.Raised, u.Release.TagsListed, u.Release.Newer = true, false, nil }, nil},
		"not built":                     {unbuiltRules, func(u *facts.Update) { u.NotBuilt = true }, nil},
		"not built, no list":            {unbuiltRules, func(u *facts.Update) { u.NotBuilt, u.Release.TagsListed, u.Release.Newer = true, false, nil }, nil},
		"not built, and no such policy": {moduleRules, func(u *facts.Update) { u.NotBuilt = true }, []policy.Code{policy.NewerRelease}},
	} {
		snapshot := moduleSnapshot()
		snapshot.Updates[0].Release.Newer = []facts.NewerTag{{Version: "1.2.5"}}
		test.change(&snapshot.Updates[0])
		decision := parse(t, test.rules).Evaluate(snapshot, goodVerdict(), now)
		if !slices.Equal(codes(decision), test.want) {
			t.Errorf("%s: %+v", name, decision.Reasons)
		}
		noted := slices.ContainsFunc(decision.Notes, func(note string) bool { return strings.Contains(note, "also lists") })
		if named := len(snapshot.Updates[0].Release.Newer) > 0 && !snapshot.Updates[0].Indirect && !snapshot.Updates[0].Raised; noted != named {
			t.Errorf("%s: notes = %q", name, decision.Notes)
		}
	}
}

func TestTheHoldSaysWhatWasSeen(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	snapshot.Updates[0].NewVersion, snapshot.Updates[0].Release.Newer = "18.6", []facts.NewerTag{{Version: "18.7"}}
	const seen = "registry.example/acme/web 18.6: the registry also lists 18.7, which was there when peephole first looked, and nothing shows that 18.6 moves; if it does, name the image in two_number_tags_move"
	for _, reason := range parse(t, policyText).Evaluate(snapshot, goodVerdict(), now).Reasons {
		if reason.Code == policy.NewerRelease && reason.Detail != seen {
			t.Errorf("detail = %q", reason.Detail)
		}
	}
	snapshot.Updates[0].Release.ApartFrom, snapshot.Updates[0].Release.Newer = "18.6.2", []facts.NewerTag{{Version: "18.7", TagDates: facts.TagDates{AbsentAt: now.Add(-day)}}, {Version: "18.6.2"}, {Version: "18.6.1"}}
	const apart = "registry.example/acme/web 18.6: the registry also lists 18.6.2, which was there when peephole first looked, and 18.6 does not serve the content of 18.6.2, so it does not move with it; if it does, name the image in two_number_tags_move"
	if decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now); !slices.ContainsFunc(decision.Reasons, func(reason policy.Reason) bool {
		return reason.Code == policy.NewerRelease && reason.Outcome == policy.Hold && reason.Detail == apart
	}) {
		t.Errorf("apart from its longer release: %+v", decision.Reasons)
	}
	for index := range snapshot.Updates[0].Release.Newer {
		snapshot.Updates[0].Release.Newer[index].AbsentAt = now.Add(-day)
	}
	if decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now); slices.Contains(codes(decision), policy.NewerRelease) || !slices.ContainsFunc(decision.Notes, func(note string) bool { return strings.Contains(note, "does not serve the content of 18.6.2") }) {
		t.Errorf("apart from a longer release that is young: %+v", decision)
	}
	snapshot.Updates[0].Release.ApartFrom, snapshot.Updates[0].Release.Newer = "", []facts.NewerTag{{Version: "18.7"}}
	snapshot.Updates[0].Datasource = facts.GitHubActions
	if decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now); !slices.ContainsFunc(decision.Notes, func(note string) bool { return strings.HasSuffix(note, "name the action in two_number_tags_move") }) {
		t.Errorf("notes = %q", decision.Notes)
	}
	snapshot.Updates[0].Datasource = facts.Container
	snapshot.Updates[0].Release.Newer, snapshot.Updates[0].Release.TagsListed = nil, false
	for why, want := range map[string]string{"": "there is no list", "the list took too long": "the list took too long"} {
		snapshot.Updates[0].Release.TagsUnlisted = why
		decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
		if !slices.ContainsFunc(decision.Reasons, func(reason policy.Reason) bool {
			return reason.Code == policy.TagsUnlisted && strings.HasSuffix(reason.Detail, ": "+want)
		}) {
			t.Errorf("%q: reasons = %+v", why, decision.Reasons)
		}
	}
}

func TestTagsThatTheOperatorCallsMovingFollowNothing(t *testing.T) {
	t.Parallel()

	rules := parse(t, policyText+"\ntwo_number_tags_move: [\"registry.example/acme/*\"]\n")
	for name, test := range map[string]struct {
		change func(*facts.Update)
		moves  bool
	}{
		"two numbers":       {func(*facts.Update) {}, true},
		"with a suffix":     {func(u *facts.Update) { u.NewVersion = "3.12-slim" }, true},
		"three numbers":     {func(u *facts.Update) { u.NewVersion = "3.12.1" }, false},
		"another image":     {func(u *facts.Update) { u.Package = "registry.example/other/web" }, false},
		"an action":         {func(u *facts.Update) { u.Datasource, u.Package = facts.GitHubActions, "registry.example/acme/web" }, true},
		"a chart of a name": {func(u *facts.Update) { u.Datasource = facts.Helm }, false},
	} {
		snapshot := goodSnapshot()
		update := &snapshot.Updates[0]
		update.NewVersion, update.Release.Newer, update.Release.TagsListed = "3.12", []facts.NewerTag{{Version: "3.13"}, {Version: "3.12.4"}}, false
		update.Release.ApartFrom = "3.12.4"
		test.change(update)
		rules.SettleTags(&snapshot)
		if update.Release.TagMoves != test.moves || (len(update.Release.Newer) == 0) != test.moves || (update.Release.ApartFrom == "") != test.moves {
			t.Errorf("%s: %+v", name, update.Release)
		}
		scanned(&snapshot)
		refused := slices.ContainsFunc(rules.Evaluate(snapshot, goodVerdict(), now).Reasons, func(reason policy.Reason) bool {
			return reason.Code == policy.NewerRelease || reason.Code == policy.TagsUnlisted
		})
		if test.moves && refused {
			t.Errorf("%s is held", name)
		}
	}
}

func TestAnApprovalEndsWithTheListItRestsOn(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	verdict := goodVerdict()
	for listed, want := range map[time.Time]time.Time{{}: now.Add(15 * time.Minute), now.Add(-4 * time.Minute): now.Add(11 * time.Minute)} {
		snapshot.Updates[0].Release.TagsListedAt = listed
		if decision := parse(t, policyText).Evaluate(snapshot, verdict, now); decision.ExpiresAt == nil || !decision.ExpiresAt.Equal(want) {
			t.Errorf("list of %v: expires at %v, want %v", listed, decision.ExpiresAt, want)
		}
	}
}
