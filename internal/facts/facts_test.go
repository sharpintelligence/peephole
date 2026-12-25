package facts_test

import (
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestSoakStart(t *testing.T) {
	t.Parallel()

	seen := time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)
	confirmed := func(release facts.Release) facts.Release {
		release.Availability, release.Content = facts.Available, facts.ContentMatches
		return release
	}
	before, after := seen.AddDate(0, 0, -5), seen.AddDate(0, 0, 5)
	for name, test := range map[string]struct {
		release facts.Release
		want    time.Time
	}{
		"published before it was seen":          {confirmed(facts.Release{FirstSeenAt: seen, PublishedAt: &before}), seen},
		"no publish date":                       {confirmed(facts.Release{FirstSeenAt: seen}), seen},
		"published after it was seen":           {confirmed(facts.Release{FirstSeenAt: seen, PublishedAt: &after}), after},
		"later date of the publisher":           {confirmed(facts.Release{FirstSeenAt: seen, ClaimedAt: &after}), after},
		"older date of the publisher":           {confirmed(facts.Release{FirstSeenAt: seen, ClaimedAt: &before}), seen},
		"never seen":                            {confirmed(facts.Release{PublishedAt: &before}), time.Time{}},
		"missing":                               {facts.Release{Availability: facts.Missing, Content: facts.ContentUnverified, FirstSeenAt: seen}, time.Time{}},
		"other content":                         {facts.Release{Availability: facts.Available, Content: facts.ContentDiffers, FirstSeenAt: seen}, time.Time{}},
		"pinned before it was seen":             {confirmed(facts.Release{FirstSeenAt: seen, PinnedAt: before}), before},
		"pinned after it was seen":              {confirmed(facts.Release{FirstSeenAt: seen, PinnedAt: after}), seen},
		"pinned before it was pushed":           {confirmed(facts.Release{FirstSeenAt: seen, PinnedAt: before.AddDate(0, 0, -1), PushedAt: &before}), before},
		"pinned, never seen":                    {confirmed(facts.Release{PinnedAt: before}), time.Time{}},
		"pinned, other content":                 {facts.Release{Availability: facts.Available, Content: facts.ContentDiffers, FirstSeenAt: seen, PinnedAt: before}, time.Time{}},
		"uploaded long before it was seen":      {confirmed(facts.Release{FirstSeenAt: seen, UploadedAt: &before}), before},
		"uploaded, never seen":                  {confirmed(facts.Release{UploadedAt: &before}), before},
		"uploaded after it was seen":            {confirmed(facts.Release{FirstSeenAt: seen, UploadedAt: &after}), after},
		"uploaded, later date of the publisher": {confirmed(facts.Release{UploadedAt: &before, ClaimedAt: &after}), after},
		"uploaded, pinned earlier":              {confirmed(facts.Release{FirstSeenAt: seen, UploadedAt: &before, PinnedAt: before.AddDate(0, 0, -1)}), before},
		"uploaded, other content":               {facts.Release{Availability: facts.Available, Content: facts.ContentDiffers, FirstSeenAt: seen, UploadedAt: &before}, time.Time{}},
		"uploaded, missing":                     {facts.Release{Availability: facts.Missing, Content: facts.ContentDiffers, UploadedAt: &before}, time.Time{}},
	} {
		if got, started := test.release.SoakStart(); !got.Equal(test.want) || started == test.want.IsZero() {
			t.Errorf("%s: soak starts at %v (%t), want %v", name, got, started, test.want)
		}
	}
}

func TestSinceWhenANewerTagIsThere(t *testing.T) {
	t.Parallel()

	seen := time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)
	before, after := seen.AddDate(0, 0, -5), seen.AddDate(0, 0, 5)
	for name, test := range map[string]struct {
		tag               facts.NewerTag
		since, bySighting time.Time
	}{
		"in the line, never missing":                {facts.NewerTag{TagDates: facts.TagDates{FirstSeenAt: seen}}, time.Time{}, time.Time{}},
		"in the line, once missing":                 {facts.NewerTag{TagDates: facts.TagDates{AbsentAt: before, FirstSeenAt: seen}}, before, before},
		"in the line, received later":               {facts.NewerTag{UploadedAt: &seen, TagDates: facts.TagDates{AbsentAt: before, FirstSeenAt: after}}, seen, before},
		"other suffix, never dated":                 {facts.NewerTag{OtherSuffix: true}, time.Time{}, time.Time{}},
		"other suffix, first seen":                  {facts.NewerTag{OtherSuffix: true, TagDates: facts.TagDates{FirstSeenAt: seen}}, seen, seen},
		"other suffix, its line listed long before": {facts.NewerTag{OtherSuffix: true, TagDates: facts.TagDates{AbsentAt: before, FirstSeenAt: seen}}, seen, seen},
		"other suffix, received before":             {facts.NewerTag{OtherSuffix: true, UploadedAt: &before, TagDates: facts.TagDates{FirstSeenAt: seen}}, before, seen},
		"other suffix, received after":              {facts.NewerTag{OtherSuffix: true, UploadedAt: &after, TagDates: facts.TagDates{FirstSeenAt: seen}}, seen, seen},
		"other suffix, received and never dated":    {facts.NewerTag{OtherSuffix: true, UploadedAt: &before}, before, time.Time{}},
	} {
		if got := test.tag.Since(); !got.Equal(test.since) {
			t.Errorf("%s: Since() = %s, want %s", name, got, test.since)
		}
		if got := test.tag.SeenSince(); !got.Equal(test.bySighting) {
			t.Errorf("%s: SeenSince() = %s, want %s", name, got, test.bySighting)
		}
	}
}
