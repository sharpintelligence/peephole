package policy

import (
	"fmt"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

// SettleTags takes back what follows the tags of two numbers of which the
// operator says that they move. It has to run before a snapshot is stored,
// because a reviewer's prompts are made from that.
func (p *Policy) SettleTags(snapshot *facts.Snapshot) {
	for index := range snapshot.Updates {
		update := &snapshot.Updates[index]
		if p.TagMoves(*update) {
			update.Release.TagMoves, update.Release.Newer, update.Release.ApartFrom = true, nil, ""
		}
	}
}

// TagMoves reports whether the operator says that the tag an update moves to
// moves with its releases. Nothing has to be asked about such a tag.
func (p *Policy) TagMoves(update facts.Update) bool {
	return update.NamesRelease() && version.TwoNumbers(update.NewVersion) && matchesPackage(p.MovingTags, update)
}

// newerRelease finds updates to a release that a higher one of the same line
// follows, if that one is there for longer than the bot waits before it
// proposes a release and the soak together. Before that, a bot that waits could
// not have done better: nearly every release of a busy project has a successor
// that is older than the soak. If nobody knows since when it is there, it is
// old. A module whose version others choose does not count, and neither does
// an action that another one pins inside: the bot cannot propose a newer one.
func (e examination) newerRelease() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		if update.ChosenByOthers() || e.neverBuilt(update) {
			continue
		}
		for _, newer := range update.Release.Newer {
			if e.couldBeProposed(update, newer) {
				found = append(found, alsoListed(update, newer))
				break
			}
		}
	}
	return found
}

func (e examination) couldBeProposed(update facts.Update, newer facts.NewerTag) bool {
	soak := e.soakFor(update)
	wait := soak
	if e.policy.BotWaits != nil {
		wait = time.Duration(*e.policy.BotWaits)
	}
	return !e.now.Before(newer.Since().Add(wait + soak))
}

// hasSoaked goes only by what peephole saw, because it is for advice to take
// the newer release, and a publisher can claim any date.
func (e examination) hasSoaked(update facts.Update, newer facts.NewerTag) bool {
	return !e.now.Before(newer.SeenSince().Add(e.soakFor(update)))
}

// alsoListed says what was seen. That a tag of two numbers is a release is only
// what is left when nothing shows that it moves, or what its content shows. A
// tag with other numbers in its suffix is not called a release of the line.
func alsoListed(update facts.Update, newer facts.NewerTag) string {
	since := ", which was there when peephole first looked"
	switch at := newer.Since(); {
	case at.IsZero():
	case newer.PublishedAt != nil && at.Equal(*newer.PublishedAt):
		since = ", and its publisher dates it " + timestamp(at)
	case newer.UploadedAt != nil && at.Equal(*newer.UploadedAt):
		since = ", which it received at " + timestamp(at)
	case !newer.OtherSuffix && at.Equal(newer.AbsentAt):
		since = ", which appeared after " + timestamp(at)
	default:
		since = ", which peephole first saw at " + timestamp(at)
	}
	text := fmt.Sprintf("%s: the registry also lists %s%s", describe(update), newer.Version, since)
	if newer.OtherSuffix {
		text += fmt.Sprintf("; %s, and an update bot that keeps the suffix will not propose it", otherSuffix(update, newer))
	}
	switch apart := update.Release.ApartFrom; {
	case !version.TwoNumbers(update.NewVersion):
		return text
	case apart != "":
		text += fmt.Sprintf(", and %s does not serve the content of %s, so it does not move with it", update.NewVersion, apart)
	default:
		text += fmt.Sprintf(", and nothing shows that %s moves", update.NewVersion)
	}
	return text + fmt.Sprintf("; if it does, name the %s in two_number_tags_move", nounOf(update))
}

// otherSuffix says how a newer tag that is not in the line of the update
// differs from it: it is a later build of the same release, or a higher
// release that the suffix of the update does not have.
func otherSuffix(update facts.Update, newer facts.NewerTag) string {
	pinned, _ := version.Parse(update.NewVersion)
	if other, valid := version.Parse(newer.Version); valid && other.Compare(pinned) == 0 {
		return "it is a later build of the same release as " + update.NewVersion
	}
	return fmt.Sprintf("its suffix has other numbers than %s, no release with exactly that suffix is as high", update.NewVersion)
}

func nounOf(update facts.Update) string {
	if update.Datasource == facts.GitHubActions {
		return "action"
	}
	return "image"
}

// lacksTags reports whether an update needs a list of the tags and has none.
func (e examination) lacksTags(update facts.Update) bool {
	release := update.Release
	return update.NamesRelease() && !update.ChosenByOthers() && !e.neverBuilt(update) && release.Availability == facts.Available && !release.TagsListed && !release.TagMoves
}

// tagsUnlisted finds updates for which nobody can tell whether there is a newer release.
func tagsUnlisted(e examination) []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		if !e.lacksTags(update) {
			continue
		}
		why := update.Release.TagsUnlisted
		if why == "" {
			why = "there is no list"
		}
		found = append(found, fmt.Sprintf("%s: a newer release would not be seen, because the registry's list of tags cannot be used: %s", describe(update), why))
	}
	return found
}
