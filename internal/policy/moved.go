package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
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

func tagWasMissing(release facts.Release) (string, bool) {
	return fmt.Sprintf("after serving the pinned content the registry did not have this tag at %s, so the publisher may have withdrawn it", timestamp(release.MissingAt)),
		release.Content == facts.ContentMoved && !release.MissingAt.IsZero()
}

// quicklyReplaced asks for proof that the content stayed for a while. Only
// sightings are proof: in the time between the last one and the replacement
// nobody looked.
func quicklyReplaced(release facts.Release) (string, bool) {
	if release.Content != facts.ContentMoved || release.WentBack {
		return "", false
	}
	hours := correctionWindow.Hours()
	if release.LastSeenAt.Sub(release.FirstSeenAt) < correctionWindow {
		return fmt.Sprintf("peephole saw the pinned content only from %s to %s, not for %.0f hours, and other content in its place at %s, so it may have been replaced because it was broken",
			timestamp(release.FirstSeenAt), timestamp(release.LastSeenAt), hours, timestamp(release.MovedAt)), true
	}
	return fmt.Sprintf("peephole first saw the pinned content at %s and other content in its place at %s, less than %.0f hours later, which can mean that it was broken",
		timestamp(release.FirstSeenAt), timestamp(release.MovedAt), hours), release.MovedAt.Sub(release.FirstSeenAt) < correctionWindow
}

func notesOn(updates []facts.Update) []string {
	var notes []string
	for _, update := range updates {
		release := update.Release
		if len(update.NotCompared) > 0 {
			notes = append(notes, describe(update)+": nobody looked for images that stayed at the old chart's default: "+strings.Join(update.NotCompared, "; "))
		}
		for _, remark := range update.ChartRemarks {
			notes = append(notes, describe(update)+": "+remark)
		}
		if release.Content == facts.ContentMoved {
			since := release.MovedAt
			if since.IsZero() {
				since = release.LastSeenAt
			}
			notes = append(notes, fmt.Sprintf("%s: the tag has moved on and no longer serves the pinned content, since %s; peephole saw the registry serve it there from %s to %s",
				describe(update), timestamp(since), timestamp(release.FirstSeenAt), timestamp(release.LastSeenAt)))
		}
		if release.SoaksFromReturn() {
			gap := "after it had served the pinned content, the registry did not have this version or could not serve that content for a time"
			if release.ReturnedAt.Equal(release.FirstSeenAt) {
				gap = "the registry did not have this version when peephole first asked for it"
			}
			notes = append(notes, fmt.Sprintf("%s: %s; nothing before %s counts, and the soak starts then", describe(update), gap, timestamp(release.ReturnedAt)))
		}
		if update.Kind == version.Digest && release.ReplacedUnseen {
			notes = append(notes, describe(update)+": peephole never saw this tag serve the digest that runs today, so it does not know which of the two is newer")
		}
		if len(release.Newer) > 0 && !update.ChosenByOthers() {
			notes = append(notes, alsoListed(update, release.Newer[0]))
		}
	}
	slices.Sort(notes)
	return slices.Compact(notes)
}

func timestamp(moment time.Time) string {
	return moment.UTC().Format(time.RFC3339)
}
