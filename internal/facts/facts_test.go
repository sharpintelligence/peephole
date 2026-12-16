package facts_test

import (
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestSoakStart(t *testing.T) {
	t.Parallel()

	seen := time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)
	before, after := seen.AddDate(0, 0, -5), seen.AddDate(0, 0, 5)
	for name, test := range map[string]struct {
		release facts.Release
		want    time.Time
	}{
		"publish date":             {facts.Release{FirstSeenAt: seen, PublishedAt: &before}, before},
		"no publish date":          {facts.Release{FirstSeenAt: seen}, seen},
		"publish date in between":  {facts.Release{FirstSeenAt: seen, PublishedAt: &after}, seen},
		"date the publisher chose": {facts.Release{FirstSeenAt: seen, ClaimedAt: &before}, seen},
	} {
		if got := test.release.SoakStart(); !got.Equal(test.want) {
			t.Errorf("%s: soak starts at %v, want %v", name, got, test.want)
		}
	}
}
