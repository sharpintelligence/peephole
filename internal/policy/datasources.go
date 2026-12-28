package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

// evidence is a fact without which the checks of a datasource have nothing to
// look at, and would find nothing wrong.
type evidence struct {
	name  string
	known func(examination, facts.Update) bool
}

var (
	registryAnswer = evidence{"answer of its registry", func(_ examination, update facts.Update) bool { return update.Release.Availability != "" }}
	advisoryEntry  = evidence{"lookup of its known vulnerabilities", func(e examination, update facts.Update) bool {
		_, found := e.snapshot.Advisories.For(update)
		return found
	}}
	repositoryNumber = evidence{"number of its repository", func(_ examination, update facts.Update) bool {
		return update.Release.RepositoryID != 0 || update.Release.Availability != facts.Available
	}}
	laterVersions = evidence{"comparison with the later versions of its line, of which the index lists more than are asked about", func(_ examination, update facts.Update) bool {
		return update.Release.TagsUnlisted == "" || update.Release.Availability != facts.Available
	}}
	actionFacts = evidence{"comparison of the two versions of the action", func(_ examination, update facts.Update) bool { return update.Action != nil }}
	actionUses  = evidence{"place that uses the action", func(_ examination, update facts.Update) bool { return len(update.Uses) > 0 || update.Inside != nil }}
	toolPlace   = evidence{"input of an action, entry of a lock file or argument of a Dockerfile that names the version", func(_ examination, update facts.Update) bool {
		tool := update.Tool
		if tool == nil || !tool.Managed() && !tool.Passed() && !tool.Built() {
			return false
		}
		locked := tool.Manager == facts.Mise && len(update.LockedPlatforms()) > 0
		return (locked || !tool.Managed()) && (len(update.Uses) > 0 || !tool.Passed()) && (update.Dockerfile() != "" || !tool.Built())
	}}
	lockCompared = evidence{"comparison of the locked addresses and checksums with the files of the release", func(_ examination, update facts.Update) bool {
		compared := update.Release.Lock == facts.ContentMatches || update.Release.Lock == facts.ContentDiffers
		return update.Tool == nil || !update.Tool.Managed() && !update.Tool.Built() || compared || update.Release.Availability != facts.Available
	}}
)

// approvable lists every datasource that a rule can name, with what has to be
// known about each of its updates. A datasource that is not listed here cannot
// be approved, so nothing passes only because no check looks at it.
var approvable = map[facts.Datasource][]evidence{
	facts.Container:      {registryAnswer, advisoryEntry},
	facts.Go:             {registryAnswer, advisoryEntry},
	facts.GitHubActions:  {registryAnswer, repositoryNumber, advisoryEntry, actionFacts, actionUses},
	facts.GitHubReleases: {registryAnswer, repositoryNumber, advisoryEntry, toolPlace, lockCompared},
	facts.PyPI:           {registryAnswer, advisoryEntry, laterVersions},
}

func (e examination) notCovered() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		if _, covered := approvable[update.Datasource]; !covered {
			found = append(found, fmt.Sprintf("%s: no check covers updates from %s yet", describe(update), update.Datasource))
		}
	}
	return found
}

func (e examination) evidenceMissing() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		for _, needed := range approvable[update.Datasource] {
			if !needed.known(e, update) {
				found = append(found, describe(update)+": there is no "+needed.name)
			}
		}
	}
	return found
}

func approvableNames() string {
	var names []string
	for datasource := range approvable {
		names = append(names, string(datasource))
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

// actionsThat collects what is wrong with the actions of a change. Where
// nothing is known about one, evidenceMissing refuses it.
func actionsThat(problems func(facts.Update, facts.ActionChange) []string) func(examination) []string {
	return func(e examination) []string {
		var found []string
		for _, update := range e.snapshot.Updates {
			if update.Action == nil {
				continue
			}
			for _, problem := range problems(update, *update.Action) {
				found = append(found, describe(update)+": "+problem)
			}
		}
		return found
	}
}

func notOnBranch(_ facts.Update, action facts.ActionChange) []string {
	return one(action.Branch == "", "the commit is not on %s of its repository. GitHub shows commits that exist only in a fork in the same way", action.NotFoundOn)
}

// oldVersionWrong refuses to call an update newer when the comment does not
// say truthfully what runs today.
func oldVersionWrong(update facts.Update, action facts.ActionChange) []string {
	return one(action.ReplacedCommit != update.OldDigest, "the commit that is replaced is not what %s points to, so it is not known which of the two is newer", update.OldVersion)
}

func actionUnreadable(_ facts.Update, action facts.ActionChange) []string {
	return one(action.Unreadable != "", "%s", action.Unreadable)
}

func actionDiffers(_ facts.Update, action facts.ActionChange) []string {
	return action.Differs
}

func repositoryReplaced(release facts.Release) (string, bool) {
	return "the name of its repository belonged to another repository before", release.AnotherRepository
}

// tagMoved refuses any sign that the version of an action ever meant another
// commit. An image tag is rebuilt as a matter of course; the tag of a
// released action is not, and moving one is how actions were taken over. The
// release of a tool is watched in the same way, with its files: what peephole
// saw of it first is all that it may ever be.
func (e examination) tagMoved() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		changed := update.Release.Content == facts.ContentMoved || update.Release.OtherContent
		switch {
		case update.Datasource == facts.GitHubReleases && (changed || update.Release.Content == facts.ContentDiffers):
			found = append(found, describe(update)+": peephole saw this release with another commit or other files before, so it was changed after it was published")
		case update.Datasource != facts.GitHubActions:
		case update.Kind == version.Digest:
			found = append(found, describe(update)+": the version stays the same and its commit changes, so its tag was moved")
		case changed:
			found = append(found, describe(update)+": peephole saw the tag point to another commit as well, so it was moved")
		}
	}
	return found
}
