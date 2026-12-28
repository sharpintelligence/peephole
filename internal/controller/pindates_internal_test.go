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
	uses, inside := []facts.ActionUse{{Path: ".github/workflows/ci.yml", Line: 6}}, &facts.InnerUse{Action: "acme/outer", Commit: "4567def"}
	updates := []struct {
		name   string
		update facts.Update
		dated  bool
	}{
		{"image digest", facts.Update{Datasource: facts.Container, NewDigest: "sha256:pinned"}, true},
		{"image tag", facts.Update{Datasource: facts.Container, NewVersion: "1.2.4"}, false},
		{"action in a workflow", facts.Update{Datasource: facts.GitHubActions, NewDigest: "0123abc", Uses: uses}, true},
		{"action in a workflow and inside another", facts.Update{Datasource: facts.GitHubActions, NewDigest: "0123abc", Uses: uses, AlsoInside: []facts.InnerUse{*inside}}, true},
		{"action inside another only", facts.Update{Datasource: facts.GitHubActions, NewDigest: "0123abc", Inside: inside}, false},
		{"action that no workflow is seen to use", facts.Update{Datasource: facts.GitHubActions, NewDigest: "0123abc"}, false},
		{"action without a commit", facts.Update{Datasource: facts.GitHubActions, NewVersion: "v1.2.4", Uses: uses}, false},
		{"action whose tag was gone or elsewhere before the push", facts.Update{Datasource: facts.GitHubActions, NewDigest: "0123abc", Uses: uses, Release: facts.Release{Sightings: facts.Sightings{OtherAnswerAt: at(30)}}}, true},
		{"action whose tag was gone or elsewhere after the push", facts.Update{Datasource: facts.GitHubActions, NewDigest: "0123abc", Uses: uses, Release: facts.Release{Sightings: facts.Sightings{OtherAnswerAt: at(1)}}}, false},
		{"image digest whose tag served other content after the push", facts.Update{Datasource: facts.Container, NewDigest: "sha256:pinned", Release: facts.Release{Sightings: facts.Sightings{OtherAnswerAt: at(1)}}}, true},
		{"image digest that was gone before the push", facts.Update{Datasource: facts.Container, NewDigest: "sha256:pinned", Release: facts.Release{Sightings: facts.Sightings{GoneAnswerAt: at(30)}}}, true},
		{"image digest that was gone after the push", facts.Update{Datasource: facts.Container, NewDigest: "sha256:pinned", Release: facts.Release{Sightings: facts.Sightings{GoneAnswerAt: at(1), OtherAnswerAt: at(1)}}}, false},
		{"Go module", facts.Update{Datasource: facts.Go, NewVersion: "v1.2.4", NewDigest: "h1:hash"}, false},
		{"version of a tool", facts.Update{Datasource: facts.GitHubReleases, NewVersion: "v1.2.4", Uses: uses}, false},
		{"package of a lock file", facts.Update{Datasource: facts.PyPI, NewVersion: "1.2.4", NewDigest: "sha256:locked"}, false},
	}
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
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := facts.Snapshot{Subject: facts.Subject{HeadSHA: head}, Author: bot, Pushes: test.pushes}
			var dated []bool
			for _, update := range updates {
				snapshot.Updates = append(snapshot.Updates, update.update)
				dated = append(dated, update.dated)
			}
			addPinDates(&snapshot, now)
			for index, update := range snapshot.Updates {
				want := time.Time{}
				if dated[index] {
					want = test.want
				}
				if pinned := update.Release.PinnedAt; !pinned.Equal(want) {
					t.Errorf("%s: pinned at %v, want %v", updates[index].name, pinned, want)
				}
			}
		})
	}
}
