package policy

import (
	"fmt"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

// SettleTags takes back what follows the tags of two numbers of which the
// operator says that they move. It has to run before a snapshot is stored,
// because a reviewer's prompts are made from that.
func (p *Policy) SettleTags(snapshot *facts.Snapshot) {
	for index := range snapshot.Updates {
		update := &snapshot.Updates[index]
		if update.NamesRelease() && version.TwoNumbers(update.NewVersion) && matchesPackage(p.MovingTags, *update) {
			update.Release.TagMoves, update.Release.Newer = true, nil
		}
	}
}

// newerRelease finds updates to a release that a higher one of the same line
// follows, if that one exists for longer than the soak. Its age counts from the
// last time peephole saw the registry without it. One that was always there is
// old. The version of an indirect module is chosen by the modules that need it,
// and nearly always is behind the newest, so that says nothing about the update.
func (e examination) newerRelease() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		if update.Indirect || e.neverBuilt(update) {
			continue
		}
		for _, newer := range update.Release.Newer {
			if e.hasSoaked(update, newer) {
				found = append(found, alsoListed(update, newer))
				break
			}
		}
	}
	return found
}

func (e examination) hasSoaked(update facts.Update, newer facts.NewerTag) bool {
	return !e.now.Before(newer.AbsentAt.Add(e.soakFor(update)))
}

// alsoListed says what was seen. That a tag of two numbers is a release is only
// what is left when nothing shows that it moves.
func alsoListed(update facts.Update, newer facts.NewerTag) string {
	since := "which was there when peephole first looked"
	if !newer.AbsentAt.IsZero() {
		since = "which appeared after " + timestamp(newer.AbsentAt)
	}
	text := fmt.Sprintf("%s: the registry also lists %s, %s", describe(update), newer.Version, since)
	if version.TwoNumbers(update.NewVersion) {
		text += fmt.Sprintf(", and nothing shows that %s moves; if it does, name the %s in two_number_tags_move", update.NewVersion, nounOf(update))
	}
	return text
}

func nounOf(update facts.Update) string {
	if update.Datasource == facts.GitHubActions {
		return "action"
	}
	return "image"
}

// tagsUnlisted finds updates for which nobody can tell whether there is a newer release.
func tagsUnlisted(e examination) []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		release := update.Release
		if !update.NamesRelease() || update.Indirect || e.neverBuilt(update) || release.Availability != facts.Available || release.TagsListed || release.TagMoves {
			continue
		}
		why := release.TagsUnlisted
		if why == "" {
			why = "there is no list"
		}
		found = append(found, fmt.Sprintf("%s: a newer release would not be seen, because the registry's list of tags cannot be used: %s", describe(update), why))
	}
	return found
}
