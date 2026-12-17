package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// correctionWindow is how soon after its first sighting a replaced build looks
// like one its publisher corrected, and not like a routine rebuild.
const correctionWindow = 24 * time.Hour

var (
	comparedStates   = []facts.ContentState{facts.ContentMatches, facts.ContentMoved, facts.ContentDiffers}
	lesserSeverities = []facts.Severity{facts.Low, facts.Moderate}
)

func contentGone(release facts.Release) (string, bool) {
	return release.Gone, release.Gone != ""
}

func tagWentBack(release facts.Release) (string, bool) {
	return "after the pinned content the tag went back to what it served before, so the publisher withdrew it", release.Content == facts.ContentMoved && release.WentBack
}

func quicklyReplaced(release facts.Release) (string, bool) {
	quick := release.Content == facts.ContentMoved && !release.WentBack && release.MovedAt.Sub(release.FirstSeenAt) < correctionWindow
	return fmt.Sprintf("the publisher replaced the pinned content within %.0f hours of its first sighting, which can mean that it was broken", correctionWindow.Hours()), quick
}

func successorUnscanned(release facts.Release) (string, bool) {
	return "the content the tag serves now has not been compared with the pinned content yet", release.Successor.State == facts.ComparisonPending
}

// successorFixes counts a severity it does not know as serious, because nothing says that it is harmless.
func successorFixes(release facts.Release) (string, bool) {
	var serious []string
	for _, advisory := range release.Successor.Fixed {
		if !slices.Contains(lesserSeverities, advisory.Severity) {
			serious = append(serious, fmt.Sprintf("%s (%s) in %s", advisory.ID, advisory.Severity, advisory.Package))
		}
	}
	slices.Sort(serious)
	return "the content the tag serves now fixes what the pinned content still has: " + strings.Join(serious, ", "), len(serious) > 0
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
