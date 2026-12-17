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
	return fmt.Sprintf("the publisher replaced the pinned content within %.0f hours of its first sighting, which can mean that it was broken", correctionWindow.Hours()), quick
}

// WantsSuccessorScan reports whether the content the tag of an update serves
// now has to be compared with the pinned content. That is so only once a rule
// allows the update, its soak is over and nothing else speaks against the
// pinned content, so that not every move of a tag causes a scan.
func (p *Policy) WantsSuccessorScan(repository string, update facts.Update, now time.Time) bool {
	rule, allowed := p.ruleFor(repository, update)
	if !allowed || update.Release.Content != facts.ContentMoved {
		return false
	}
	for _, problem := range []releaseProblem{contentGone, tagWentBack, quicklyReplaced} {
		if _, found := problem(update.Release); found {
			return false
		}
	}
	start, started := update.Release.SoakStart()
	return started && !now.Before(start.Add(time.Duration(*rule.Soak)))
}

func (e examination) successorScans(judge func(scan facts.UpdateAdvisories, problem string) []string) []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		if !e.policy.WantsSuccessorScan(e.snapshot.Subject.Repository, update, e.now) {
			continue
		}
		scan, scanned := e.snapshot.Advisories.ForSuccessor(update)
		for _, text := range judge(scan, e.unusable(scan, scanned)) {
			found = append(found, describe(update)+": "+text)
		}
	}
	return found
}

func (e examination) successorUnscanned() []string {
	return e.successorScans(func(_ facts.UpdateAdvisories, problem string) []string {
		return one(problem != "", "the content the tag serves now is not compared with the pinned content: %s", problem)
	})
}

// successorBetter applies the rule for updates to the step from what the tag
// serves now to the pinned content. Before is therefore the newer content.
func (e examination) successorBetter() []string {
	return e.successorScans(func(scan facts.UpdateAdvisories, _ string) []string {
		var found []string
		for _, advisory := range scan.Introduced {
			if advisory.Exploited {
				found = append(found, fmt.Sprintf("the content the tag serves now fixes %s (%s, known to be exploited) in %s", advisory.ID, advisory.Severity, advisory.Package))
			}
		}
		for _, balance := range scan.Balances {
			if balance.Worse() {
				found = append(found, fmt.Sprintf("the content the tag serves now is better: %d critical and %d high vulnerabilities, the pinned content has %d and %d (%s)",
					balance.Before.Critical, balance.Before.High, balance.After.Critical, balance.After.High, balance.Platform))
			}
		}
		return found
	})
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
