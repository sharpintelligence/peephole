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
