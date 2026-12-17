package policy

import (
	"fmt"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

// newerRelease finds updates to a release that a higher one of the same line
// follows, if that one exists for longer than the soak. Its age counts from the
// last time peephole saw the registry without it. One that was always there is old.
func (e examination) newerRelease() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		for _, newer := range update.Release.Newer {
			if !e.now.Before(newer.AbsentAt.Add(e.soakFor(update))) {
				found = append(found, fmt.Sprintf("%s: the registry has the newer release %s, %s", describe(update), newer.Version, sinceWhen(newer)))
				break
			}
		}
	}
	return found
}

func sinceWhen(newer facts.NewerTag) string {
	if newer.AbsentAt.IsZero() {
		return "which was there when peephole first looked"
	}
	return "which appeared after " + timestamp(newer.AbsentAt)
}

// tagsUnlisted finds images for which nobody can tell whether there is a newer release.
func tagsUnlisted(e examination) []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		if update.Datasource == facts.Container && update.Release.Availability == facts.Available && version.HasLine(update.NewVersion) && !update.Release.TagsListed {
			found = append(found, describe(update)+": the registry did not list its tags, so a newer release would not be seen")
		}
	}
	return found
}
