package policy

import (
	"fmt"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

// followed finds versions that another one followed within days. What the build cannot use does not matter, whether it is broken or not.
func (e examination) followed(soaking bool) []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		if update.Release.SupersededBy != "" && !e.neverBuilt(update) && e.soaks(update) == soaking {
			found = append(found, e.describeSuccessor(update))
		}
	}
	return found
}

// superseded holds only while the update soaks. Waiting longer would change nothing.
func (e examination) superseded() []string {
	return e.followed(true)
}

// replaced lists what was replaced soon after it appeared, which only a person can judge.
func (e examination) replaced() []string {
	return append(e.followed(false), releasesThat(quicklyReplaced)(e)...)
}

func (e examination) describeSuccessor(update facts.Update) string {
	release := update.Release
	text := describe(update) + " was followed within days by " + release.SupersededBy
	if release.ClaimedAt != nil && release.SupersededAt != nil {
		text = fmt.Sprintf("%s of %s was followed by %s of %s", describe(update), timestamp(*release.ClaimedAt), release.SupersededBy, timestamp(*release.SupersededAt))
	}
	text += ", so it may have been replaced because it was broken"
	if update.Kind == version.Unknown || update.OldVersion == "" {
		text += "; it is not known to be newer than what runs today"
	} else {
		text += "; today's version " + update.OldVersion + " is older than both"
	}
	scan, _ := e.scanOf(update)
	var fixes []string
	for _, advisory := range scan.FixedNext {
		fixes = append(fixes, advisory.ID)
	}
	if len(fixes) > 0 {
		text += fmt.Sprintf("; according to the %s, %s fixes %s", scan.Scanner, release.SupersededBy, strings.Join(fixes, ", "))
	}
	if release.Withdrawn != "" {
		text += "; it was " + release.Withdrawn
	}
	return text
}
