package comment

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const advisoriesShown = 10

func renderAdvisories(report *facts.AdvisoryReport) string {
	if report == nil {
		return ""
	}
	images := slices.DeleteFunc(slices.Clone(report.Updates), ofAction)
	actions := slices.DeleteFunc(slices.Clone(report.Updates), func(scan facts.UpdateAdvisories) bool { return !ofAction(scan) })
	return renderImages(images) + renderActionAdvisories(actions)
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
