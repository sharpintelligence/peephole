package comment

import (
	"fmt"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const advisoriesShown = 10

func renderAdvisories(report *facts.AdvisoryReport) string {
	if report == nil || len(report.Updates) == 0 {
		return ""
	}
	var text strings.Builder
	text.WriteString("\n**What the image scanner reports**\n\nA list of reported fixes is not proof, and does not shorten the soak.\n\n")
	for index, scan := range report.Updates {
		if index == listLimit {
			_, _ = fmt.Fprintf(&text, "- and %d more\n", len(report.Updates)-listLimit)
			break
		}
		name := safetext.Code(scan.Update.Package, nameLimit)
		if scan.Unscanned != "" {
			_, _ = fmt.Fprintf(&text, "- %s was not scanned: %s\n", name, safetext.Code(scan.Unscanned, detailLimit))
			continue
		}
		_, _ = fmt.Fprintf(&text, "- %s: %s, %s, %d unchanged%s\n", name, summarize("fixed", scan.Fixed), summarize("introduced", scan.Introduced), len(scan.Unchanged), summarizeNotJudged(scan.NotJudged))
	}
	return text.String()
}

func summarize(what string, advisories []facts.Advisory) string {
	if len(advisories) == 0 {
		return "0 " + what
	}
	var names []string
	for _, advisory := range advisories[:min(len(advisories), advisoriesShown)] {
		names = append(names, safetext.Code(fmt.Sprintf("%s (%s)", advisory.ID, advisory.Severity), nameLimit))
	}
	if hidden := len(advisories) - len(names); hidden > 0 {
		names = append(names, fmt.Sprintf("%d more", hidden))
	}
	return fmt.Sprintf("%d %s (%s)", len(advisories), what, strings.Join(names, ", "))
}

func summarizeNotJudged(packages []string) string {
	if len(packages) == 0 {
		return ""
	}
	shown := packages[:min(len(packages), advisoriesShown)]
	text := fmt.Sprintf("; %d packages not judged, before or after: %s", len(packages), safetext.Code(strings.Join(shown, ", "), detailLimit))
	if hidden := len(packages) - len(shown); hidden > 0 {
		text += fmt.Sprintf(" and %d more", hidden)
	}
	return text
}
