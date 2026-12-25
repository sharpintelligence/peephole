package comment

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const namesListed = 12

func ofAction(scan facts.UpdateAdvisories) bool {
	return scan.Update.Datasource == facts.GitHubActions
}

func renderActionAdvisories(scans []facts.UpdateAdvisories) string {
	if len(scans) == 0 {
		return ""
	}
	var text strings.Builder
	text.WriteString("\n**What the GitHub advisory database says about the actions**\n\nEvery new entry holds the update, whatever its severity.\n\n")
	for _, scan := range scans[:min(len(scans), listLimit)] {
		name := safetext.Code(scan.Update.Package, nameLimit)
		if scan.Unscanned != "" {
			_, _ = fmt.Fprintf(&text, "- %s was not looked up: %s\n", name, safetext.Code(scan.Unscanned, detailLimit))
			continue
		}
		_, _ = fmt.Fprintf(&text, "- %s: %d fixed, %d unchanged, %s\n", name, len(scan.Fixed), len(scan.Unchanged), summarizeNew(scan.Introduced))
	}
	writeHidden(&text, len(scans))
	return text.String()
}

func renderActions(updates []facts.Update) string {
	updates = slices.DeleteFunc(slices.Clone(updates), func(update facts.Update) bool { return update.Action == nil })
	if len(updates) == 0 {
		return ""
	}
	var text strings.Builder
	text.WriteString("\n**What differs in the actions**\n\n")
	for _, update := range updates[:min(len(updates), listLimit)] {
		where := "not found on a branch"
		if update.Action.Branch != "" {
			where = "on branch " + safetext.Code(update.Action.Branch, nameLimit)
		}
		_, _ = fmt.Fprintf(&text, "- %s%s, commit %s %s\n", safetext.Code(update.Package, nameLimit), inside(update), safetext.Code(update.NewDigest, nameLimit), where)
		for _, difference := range update.Action.Differences {
			_, _ = fmt.Fprintf(&text, "  - %s: %s\n", difference.Sentence(), listed(difference.Names, difference.Total))
		}
		if loads := update.Action.Loads; len(loads) > 0 {
			_, _ = fmt.Fprintf(&text, "  - it runs %d other actions or images, %d of them not pinned to their content: %s\n", len(loads), len(update.Action.Movable), listed(loads, len(loads)))
		}
	}
	writeHidden(&text, len(updates))
	return text.String()
}

func writeHidden(text *strings.Builder, total int) {
	if total > listLimit {
		_, _ = fmt.Fprintf(text, "- and %d more\n", total-listLimit)
	}
}

func listed(names []string, total int) string {
	var shown []string
	for _, name := range names[:min(len(names), namesListed)] {
		shown = append(shown, safetext.Code(name, nameLimit))
	}
	if hidden := total - len(shown); hidden > 0 {
		shown = append(shown, fmt.Sprintf("%d more", hidden))
	}
	return strings.Join(shown, ", ")
}
