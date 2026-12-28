package comment

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	advisoriesShown = 10

	moduleHeading  = "\n**What the Go vulnerability database says**\n\nIt does not rate severity, so every new vulnerability holds the update.\n\n"
	packageHeading = "\n**What pypi.org lists as known vulnerabilities**\n\nNo severity is read from the list, so every new vulnerability holds the update.\n\n"
)

func renderAdvisories(report *facts.AdvisoryReport, updates []facts.Update) string {
	if report == nil {
		return ""
	}
	from := func(datasource facts.Datasource) []facts.UpdateAdvisories {
		return slices.DeleteFunc(slices.Clone(report.Updates), func(scan facts.UpdateAdvisories) bool { return scan.Update.Datasource != datasource })
	}
	images := slices.DeleteFunc(slices.Clone(report.Updates), func(scan facts.UpdateAdvisories) bool {
		return scan.Update.Datasource == facts.Go || scan.Update.Datasource == facts.PyPI || ofAction(scan) || ofTool(scan)
	})
	actions := slices.DeleteFunc(slices.Clone(report.Updates), func(scan facts.UpdateAdvisories) bool { return !ofAction(scan) })
	tools := slices.DeleteFunc(slices.Clone(report.Updates), func(scan facts.UpdateAdvisories) bool { return !ofTool(scan) })
	return renderImages(images) + renderLookups(moduleHeading, from(facts.Go)) + renderLookups(packageHeading, from(facts.PyPI)) + renderActionAdvisories(actions) + renderToolAdvisories(tools, updates)
}

// writeAdded names the packages that are new in a rebuild.
func writeAdded(text *strings.Builder, changes []facts.ImageChange) {
	for _, change := range changes {
		if change.Kind != facts.PackagesAdded {
			continue
		}
		names := change.Names[:min(len(change.Names), advisoriesShown)]
		_, _ = fmt.Fprintf(text, "  - %d packages were added: %s", change.Total, safetext.Code(strings.Join(names, ", "), detailLimit))
		if hidden := change.Total - len(names); hidden > 0 {
			_, _ = fmt.Fprintf(text, " and %d more", hidden)
		}
		text.WriteString("\n")
	}
}

// renderLookups lists what a database that is asked about each module or
// package says, under the heading of that database.
func renderLookups(heading string, scans []facts.UpdateAdvisories) string {
	if len(scans) == 0 {
		return ""
	}
	var text strings.Builder
	text.WriteString(heading)
	var lines []string
	for _, scan := range scans {
		name := safetext.Code(scan.Update.Package, nameLimit)
		switch {
		case scan.Unscanned != "":
			lines = append(lines, fmt.Sprintf("- %s was not looked up: %s\n", name, safetext.Code(scan.Unscanned, detailLimit)))
		case len(scan.Fixed)+len(scan.Unchanged)+len(scan.Introduced) > 0:
			lines = append(lines, fmt.Sprintf("- %s: %d fixed, %d unchanged, %s\n", name, len(scan.Fixed), len(scan.Unchanged), summarizeNew(scan.Introduced)))
		}
	}
	for _, line := range lines[:min(len(lines), listLimit)] {
		text.WriteString(line)
	}
	if hidden := len(lines) - listLimit; hidden > 0 {
		_, _ = fmt.Fprintf(&text, "- and %d more\n", hidden)
	}
	if silent := len(scans) - len(lines); silent > 0 {
		_, _ = fmt.Fprintf(&text, "- %d with no known vulnerability before or after\n", silent)
	}
	return text.String()
}

func renderImages(scans []facts.UpdateAdvisories) string {
	if len(scans) == 0 {
		return ""
	}
	var text strings.Builder
	text.WriteString("\n**What the image scanner reports**\n\nCritical and high vulnerabilities count. This is what the scanner reports, not proof, and it does not shorten the soak.\n\n")
	for index, scan := range scans {
		if index == listLimit {
			_, _ = fmt.Fprintf(&text, "- and %d more\n", len(scans)-listLimit)
			break
		}
		name := safetext.Code(scan.Update.Package, nameLimit)
		if scan.Unscanned != "" {
			_, _ = fmt.Fprintf(&text, "- %s was not scanned: %s\n", name, safetext.Code(scan.Unscanned, detailLimit))
			continue
		}
		_, _ = fmt.Fprintf(&text, "- %s: %s\n", name, explain(scan.Balances))
		_, _ = fmt.Fprintf(&text, "  - of any severity: %d no longer reported, %d unchanged, %s\n", len(scan.Fixed), len(scan.Unchanged), summarizeNew(scan.Introduced))
		switch {
		case scan.Rebuild.Explained() && scan.Rebuild.Identical:
			text.WriteString("  - no file, program, package or setting differs from the old image on the platforms that are scanned; not known is whether extended attributes such as capabilities changed\n")
		case scan.Rebuild.Explained():
			text.WriteString("  - newer or added packages of the same distribution release explain every difference to the old image that is not on the fixed list of harmless ones; not known is what changed inside them, whether the image lists its packages honestly, and whether extended attributes such as capabilities changed\n")
			writeAdded(&text, scan.Changes)
		}
		writeStatements(&text, "", scan.Lost)
		writeStatements(&text, "not judged: ", scan.NotJudged)
	}
	return text.String()
}

// explain gives one sentence for all platforms, or one for each if their numbers differ.
func explain(balances []facts.Balance) string {
	var sentences []string
	for _, balance := range balances {
		if sentence := balance.Sentence(); !slices.Contains(sentences, sentence) {
			sentences = append(sentences, sentence)
		}
	}
	if len(sentences) == 1 {
		return sentences[0]
	}
	sentences = nil
	for _, balance := range balances {
		sentences = append(sentences, safetext.Code(balance.Platform, nameLimit)+" "+balance.Sentence())
	}
	return strings.Join(sentences, "; ")
}

var fixTexts = map[facts.FixState]string{
	facts.FixAvailable: "a fix is available", facts.NoFix: "no fix yet", facts.WillNotFix: "will not be fixed", facts.FixUnknown: "fix unknown",
}

func summarizeNew(advisories []facts.Advisory) string {
	if len(advisories) == 0 {
		return "0 new"
	}
	var names []string
	for _, advisory := range advisories[:min(len(advisories), advisoriesShown)] {
		details := string(advisory.Severity) + ", " + fixTexts[advisory.Fix]
		if advisory.Exploited {
			details += ", known to be exploited"
		}
		names = append(names, safetext.Code(fmt.Sprintf("%s in %s (%s)", advisory.ID, advisory.Package, details), nameLimit))
	}
	if hidden := len(advisories) - len(names); hidden > 0 {
		names = append(names, fmt.Sprintf("%d more", hidden))
	}
	return fmt.Sprintf("%d new: %s", len(advisories), strings.Join(names, ", "))
}

func writeStatements(text *strings.Builder, label string, statements []string) {
	for index, statement := range statements {
		if index == advisoriesShown {
			_, _ = fmt.Fprintf(text, "  - %sand %d more\n", label, len(statements)-advisoriesShown)
			return
		}
		_, _ = fmt.Fprintf(text, "  - %s%s\n", label, safetext.Code(statement, detailLimit))
	}
}
