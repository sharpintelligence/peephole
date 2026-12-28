package controller

import (
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestTheRegistryDatesOnlyAnOfficialImageItServes(t *testing.T) {
	t.Parallel()

	const pinned = "sha256:pinned"
	received := time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)
	official := facts.Update{Datasource: facts.Container, Package: "golang", NewVersion: "1.26", NewDigest: pinned}
	with := func(update facts.Update, content facts.ContentState, published *time.Time) facts.Update {
		update.Release = facts.Release{Availability: facts.Available, Content: content, PublishedAt: published}
		return update
	}
	goneAt := func(moment time.Time) facts.Update {
		update := with(official, facts.ContentMatches, &received)
		update.Release.Sightings = facts.Sightings{FirstSeenAt: received.AddDate(0, 0, 5), GoneAnswerAt: moment}
		return update
	}
	for name, test := range map[string]struct {
		update facts.Update
		dated  bool
	}{
		"official image that is served":   {with(official, facts.ContentMatches, &received), true},
		"with the name of the registry":   {with(facts.Update{Datasource: facts.Container, Package: "docker.io/library/golang", NewDigest: pinned}, facts.ContentMatches, &received), true},
		"the registry gives no date":      {with(official, facts.ContentMatches, nil), false},
		"a date without a time":           {with(official, facts.ContentMatches, &time.Time{}), false},
		"the tag serves other content":    {with(official, facts.ContentDiffers, &received), false},
		"the tag moved on":                {with(official, facts.ContentMoved, &received), false},
		"nothing was compared":            {with(official, facts.ContentUnverified, &received), false},
		"a tag without a digest":          {with(facts.Update{Datasource: facts.Container, Package: "golang", NewVersion: "1.26.1"}, facts.ContentMatches, &received), false},
		"a publisher's repository":        {with(facts.Update{Datasource: facts.Container, Package: "acme/app", NewDigest: pinned}, facts.ContentMatches, &received), false},
		"another registry":                {with(facts.Update{Datasource: facts.Container, Package: "ghcr.io/library/golang", NewDigest: pinned}, facts.ContentMatches, &received), false},
		"gone before the date":            {goneAt(received.Add(-time.Second)), true},
		"gone at the date":                {goneAt(received), false},
		"gone after the date":             {goneAt(received.AddDate(0, 0, 1)), false},
		"an action with a published date": {with(facts.Update{Datasource: facts.GitHubActions, Package: "library/golang", NewDigest: pinned}, facts.ContentMatches, &received), false},
	} {
		update := test.update
		addReceipt(&update)
		if got := update.Release.ReceivedAt; (got != nil) != test.dated || test.dated && !got.Equal(received) {
			t.Errorf("%s: received at %v, want a date: %t", name, got, test.dated)
		}
	}
}
