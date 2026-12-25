package controller

import (
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestTheFirstPushOfTheHeadDatesThePin(t *testing.T) {
	t.Parallel()

	const head, earlier = "head", "earlier"
	now := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	bot, person := facts.Account{ID: 4242}, facts.Account{ID: 7}
	at := func(days int) time.Time { return now.AddDate(0, 0, -days) }
	for name, test := range map[string]struct {
		pushes []facts.Push
		want   time.Time
	}{
		"created with the head":       {[]facts.Push{{Actor: bot, After: head, At: at(10)}}, at(10)},
		"pushed again unchanged":      {[]facts.Push{{Actor: bot, After: head, At: at(2)}, {Actor: bot, After: head, At: at(10)}}, at(10)},
		"rebased onto the head":       {[]facts.Push{{Actor: bot, After: head, At: at(2)}, {Actor: bot, After: earlier, At: at(10)}}, at(2)},
		"the head pushed by somebody": {[]facts.Push{{Actor: person, After: head, At: at(10)}}, time.Time{}},
		"a push after now":            {[]facts.Push{{Actor: bot, After: head, At: now.Add(time.Hour)}}, time.Time{}},
		"no push of the head":         {[]facts.Push{{Actor: bot, After: earlier, At: at(10)}}, time.Time{}},
		"no push history":             {nil, time.Time{}},
	} {
		snapshot := facts.Snapshot{
			Subject: facts.Subject{HeadSHA: head}, Author: bot, Pushes: test.pushes,
			Updates: []facts.Update{{Datasource: facts.Container, NewDigest: "sha256:pinned"}, {Datasource: facts.Container, NewVersion: "1.2.4"}, {Datasource: facts.GitHubActions, NewDigest: "0123abc"}, {Datasource: facts.GitHubReleases, NewVersion: "v1.2.4"}},
		}
		addPinDates(&snapshot, now)
		if pinned := snapshot.Updates[0].Release.PinnedAt; !pinned.Equal(test.want) || !snapshot.Updates[1].Release.PinnedAt.IsZero() || !snapshot.Updates[2].Release.PinnedAt.IsZero() || !snapshot.Updates[3].Release.PinnedAt.IsZero() {
			t.Errorf("%s: pinned at %v, want %v and nothing for a tag, an action or the version of a tool", name, pinned, test.want)
		}
	}
}
