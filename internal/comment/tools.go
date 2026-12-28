package comment

import (
	"fmt"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const placesListed = 6

func ofTool(scan facts.UpdateAdvisories) bool {
	return scan.Update.Datasource == facts.GitHubReleases
}

// passedTo names the input that carries the version of a tool, its name in
// mise.toml, or both.
func passedTo(update facts.Update) string {
	if update.Tool == nil {
		return ""
	}
	input := fmt.Sprintf(" passed to %s as %s", safetext.Code(update.Tool.Action, nameLimit), safetext.Code(update.Tool.Input, nameLimit))
	if !update.Tool.Managed() {
		return input
	}
	name := fmt.Sprintf(", which is %s in %s", safetext.Code(update.Tool.Name, nameLimit), facts.MiseConfig)
	if update.Tool.Passed() {
		name += " and is" + input
	}
	return name + ","
}

const (
	passedTools = "\n**Tool versions passed to actions**\n\n" +
		"The policy says which repository releases each tool. peephole asked that repository for the release and compared it with what it saw of it before. " +
		"It did not check that the action downloads this release, and it did not read the files.\n\n"
	managedTools = "\n**Tool versions in mise.toml**\n\n" +
		"The policy says which repository releases each tool. peephole asked that repository for the release, compared it with what it saw of it before, and compared every address and checksum of mise.lock with the files of the release and the checksums that GitHub states for them. " +
		"It did not download a file, and it did not check whether this repository installs with mise.lock or has other configuration of mise.\n\n"
)

// renderTools says what was compared for the version of a tool, and what was
// not: nobody looked at what an action downloads or what is in the files. A
// tool that is passed to an action and stands in mise.toml is in both lists.
func renderTools(updates []facts.Update) string {
	var passed, managed []facts.Update
	for _, update := range updates {
		if update.Tool == nil {
			continue
		}
		if update.Tool.Passed() {
			passed = append(passed, update)
		}
		if update.Tool.Managed() {
			managed = append(managed, update)
		}
	}
	return listTools(passedTools, passed, placesOfInput) + listTools(managedTools, managed, platformsLocked)
}

func placesOfInput(update facts.Update) string {
	var places []string
	for _, use := range update.Uses {
		places = append(places, safetext.Code(use.Place(), nameLimit))
	}
	return "at " + listSome(places)
}

func platformsLocked(update facts.Update) string {
	return fmt.Sprintf("for %d platforms of %s", len(update.LockedArtifacts), facts.MiseLock)
}

func listTools(heading string, updates []facts.Update, where func(facts.Update) string) string {
	if len(updates) == 0 {
		return ""
	}
	var text strings.Builder
	text.WriteString(heading)
	for _, update := range updates[:min(len(updates), listLimit)] {
		_, _ = fmt.Fprintf(&text, "- %s%s %s: release %s, %s%s\n", safetext.Code(update.Package, nameLimit), passedTo(update), where(update),
			safetext.Code(update.Tool.Tag(update.NewVersion), nameLimit), watched(update.Release), locked(update))
	}
	writeHidden(&text, len(updates))
	return text.String()
}

// locked says what came of the comparison with the lock file.
func locked(update facts.Update) string {
	switch {
	case !update.Tool.Managed() || update.Release.Lock == facts.ContentMatches:
		return ""
	case update.Release.Lock == facts.ContentDiffers:
		return "; mise.lock names something else"
	default:
		return "; mise.lock was not compared"
	}
}

func listSome(names []string) string {
	if hidden := len(names) - placesListed; hidden > 0 {
		names = append(names[:placesListed:placesListed], fmt.Sprintf("%d more", hidden))
	}
	return strings.Join(names, ", ")
}

func watched(release facts.Release) string {
	switch {
	case release.Availability != facts.Available:
		return "which its repository did not show"
	case release.FirstSeenAt.IsZero():
		return "which was not compared with anything"
	case release.OtherContent:
		return "whose tag or files are not what peephole saw before"
	default:
		return "with the commit of its tag and its files as peephole first saw them on " + release.FirstSeenAt.UTC().Format(time.DateOnly)
	}
}

// searchedPackages lists the packages under which the global database was
// searched for the tool of a scan.
func searchedPackages(scan facts.UpdateAdvisories, updates []facts.Update) []string {
	var names []string
	for _, update := range updates {
		if update.Tool == nil || update.Key() != scan.Update {
			continue
		}
		for _, entry := range update.Tool.AdvisoryPackages {
			names = append(names, safetext.Code(entry.String(), nameLimit))
		}
	}
	return names
}

func renderToolAdvisories(scans []facts.UpdateAdvisories, updates []facts.Update) string {
	if len(scans) == 0 {
		return ""
	}
	var text strings.Builder
	text.WriteString("\n**Known vulnerabilities of the tools**\n\n" +
		"The advisories that each repository publishes on GitHub were read, and GitHub's global advisory database only for the packages named below. " +
		"A repository that publishes none says nothing about its tool, and neither does a package without an entry. Every new entry holds the update, whatever its severity.\n\n")
	for _, scan := range scans[:min(len(scans), listLimit)] {
		name := safetext.Code(scan.Update.Package, nameLimit)
		if scan.Unscanned != "" {
			_, _ = fmt.Fprintf(&text, "- %s was not looked up: %s\n", name, safetext.Code(scan.Unscanned, detailLimit))
			continue
		}
		if packages := searchedPackages(scan, updates); len(packages) > 0 {
			name += " and the global database about " + listSome(packages)
		}
		_, _ = fmt.Fprintf(&text, "- %s: %d fixed, %d unchanged, %s\n", name, len(scan.Fixed), len(scan.Unchanged), summarizeNew(scan.Introduced))
	}
	writeHidden(&text, len(scans))
	return text.String()
}
