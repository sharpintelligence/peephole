package comment

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const placesListed = 6

func ofTool(scan facts.UpdateAdvisories) bool {
	return scan.Update.Datasource == facts.GitHubReleases
}

// passedTo names the input that carries the version of a tool.
func passedTo(update facts.Update) string {
	if update.Tool == nil {
		return ""
	}
	return fmt.Sprintf(" passed to %s as %s", safetext.Code(update.Tool.Action, nameLimit), safetext.Code(update.Tool.Input, nameLimit))
}

// renderTools says what was compared for the version of a tool, and what was
// not: nobody looked at what the action downloads.
func renderTools(updates []facts.Update) string {
	updates = slices.DeleteFunc(slices.Clone(updates), func(update facts.Update) bool { return update.Tool == nil })
	if len(updates) == 0 {
		return ""
	}
	var text strings.Builder
	text.WriteString("\n**Tool versions passed to actions**\n\n" +
		"The policy says which repository releases each tool. peephole asked that repository for the release and compared it with what it saw of it before. " +
		"It did not check that the action downloads this release, and it did not read the files.\n\n")
	for _, update := range updates[:min(len(updates), listLimit)] {
		var places []string
		for _, use := range update.Uses {
			places = append(places, safetext.Code(use.Place(), nameLimit))
		}
		_, _ = fmt.Fprintf(&text, "- %s%s at %s: release %s, %s\n", safetext.Code(update.Package, nameLimit), passedTo(update), listSome(places),
			safetext.Code(update.Tool.Tag(update.NewVersion), nameLimit), watched(update.Release))
	}
	writeHidden(&text, len(updates))
	return text.String()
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
