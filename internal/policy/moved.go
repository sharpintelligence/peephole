package policy

import (
	"fmt"
	"slices"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// correctionWindow is how soon after its first sighting a replaced build looks
// like one its publisher corrected, and not like a routine rebuild.
const correctionWindow = 24 * time.Hour

var comparedStates = []facts.ContentState{facts.ContentMatches, facts.ContentMoved, facts.ContentDiffers}

func contentGone(release facts.Release) (string, bool) {
	return release.Gone, release.Gone != ""
}

func tagWentBack(release facts.Release) (string, bool) {
	return "after the pinned content the tag went back to what it served before, so the publisher withdrew it", release.Content == facts.ContentMoved && release.WentBack
}

func quicklyReplaced(release facts.Release) (string, bool) {
	quick := release.Content == facts.ContentMoved && !release.WentBack && release.MovedAt.Sub(release.FirstSeenAt) < correctionWindow
	return fmt.Sprintf("peephole first saw the pinned content at %s and other content in its place at %s, less than %.0f hours later, which can mean that it was broken",
		timestamp(release.FirstSeenAt), timestamp(release.MovedAt), correctionWindow.Hours()), quick
}

func movedTags(updates []facts.Update) []string {
	var notes []string
	for _, update := range updates {
		release := update.Release
		if release.Content != facts.ContentMoved {
			continue
		}
		since := release.MovedAt
		if since.IsZero() {
			since = release.LastSeenAt
		}
		notes = append(notes, fmt.Sprintf("%s: the tag has moved on and no longer serves the pinned content, since %s; peephole saw the registry serve it there from %s to %s",
			describe(update), timestamp(since), timestamp(release.FirstSeenAt), timestamp(release.LastSeenAt)))
	}
	slices.Sort(notes)
	return slices.Compact(notes)
}

func timestamp(moment time.Time) string {
	return moment.UTC().Format(time.RFC3339)
}
