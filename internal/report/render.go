package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	titleLimit       = 120
	detailLimit      = 200
	updateLimit      = 100
	errorLimit       = 200
	sectionLimit     = 20
	reasonLimit      = 3
	updateShown      = 3
	hoursPerDay      = 24
	dateTimeLayout   = "2006-01-02 15:04"
	issueSizeLimit   = 60000
	truncationNotice = "\n\nThe report was cut here because GitHub limits the size of an issue. `peephole report` prints all of it.\n"
)

var outcomeText = map[policy.Outcome]string{
	policy.Merge:       "would merge",
	policy.Hold:        "hold",
	policy.NeedsPerson: "needs a person",
}

// Title is the title of the issue for a week. A week has exactly one.
func (r Report) Title() string {
	return "peephole weekly report " + r.Period.Key()
}

// Marker starts the body of the issue, so that the issue of a week can be recognised.
func (r Report) Marker() string {
	return "<!-- peephole-report:" + r.Period.Key() + " -->"
}

// Markdown renders the whole report. Every line names the pull request or
// advisory it is about and links to it; text from upstream sits in code spans.
func (r Report) Markdown() string {
	var text strings.Builder
	write := func(format string, values ...any) { _, _ = fmt.Fprintf(&text, format, values...) }

	write("%s\n# %s\n\n", r.Marker(), r.Title())
	write("From %s to %s UTC. Generated %s UTC. peephole runs in shadow mode: it decides and reports, and merges nothing.\n\n",
		r.Period.Start.Format(dateTimeLayout), r.Period.End.Add(-time.Minute).Format(dateTimeLayout), r.GeneratedAt.UTC().Format(dateTimeLayout))
	write("%s\n\n", r.headline())

	writeSection(&text, "Would have merged", len(r.WouldMerge), "Nothing was safe to merge.", func(index int) string {
		return entryLine(r.WouldMerge[index], false)
	})
	writeSection(&text, "Held, and why", len(r.Held), "Nothing is held.", func(index int) string {
		return entryLine(r.Held[index], true)
	})
	writeSection(&text, "Needs a person", len(r.NeedsPerson), "Nothing needs a person.", func(index int) string {
		return entryLine(r.NeedsPerson[index], true)
	})
	writeSection(&text, "Security fixes", len(r.Security), "No update fixed a known advisory.", func(index int) string {
		return securityLine(r.Security[index])
	})
	writeSection(&text, "Oldest waiting", len(r.Oldest), "No update is waiting.", func(index int) string {
		return oldestLine(r.Oldest[index])
	})
	writeSection(&text, "What changed since last week", len(r.Changes), "Nothing changed.", func(index int) string {
		return changeLine(r.Changes[index])
	})
	r.writeDeployments(&text)
	r.writeHealth(&text)
	return limitSize(text.String())
}

func (r Report) headline() string {
	status := "Healthy."
	if !r.Healthy() {
		status = "**Not healthy: polling has a problem, see Health below.**"
	}
	if r.DecisionCount == 0 {
		return status + " A quiet week: peephole recorded no decisions. This report is published anyway, so that a week without it means something broke."
	}
	return status + " " + r.counts()
}

func (r Report) counts() string {
	return fmt.Sprintf("%d would have merged, %d held, %d need a person, %d security fixes, %d decisions recorded.",
		len(r.WouldMerge), len(r.Held), len(r.NeedsPerson), len(r.Security), r.DecisionCount)
}

func writeSection(text *strings.Builder, heading string, count int, empty string, line func(index int) string) {
	_, _ = fmt.Fprintf(text, "## %s (%d)\n\n", heading, count)
	if count == 0 {
		_, _ = fmt.Fprintf(text, "%s\n\n", empty)
		return
	}
	for index := range min(count, sectionLimit) {
		_, _ = fmt.Fprintf(text, "- %s\n", line(index))
	}
	if count > sectionLimit {
		_, _ = fmt.Fprintf(text, "- and %d more: `peephole report` prints them all\n", count-sectionLimit)
	}
	text.WriteString("\n")
}

func pullLink(entry Entry) string {
	return safetext.Link(fmt.Sprintf("%s#%d", entry.Repository, entry.Number), entry.URL, titleLimit)
}

func entryLine(entry Entry, withReasons bool) string {
	line := fmt.Sprintf("%s %s", pullLink(entry), safetext.Code(entry.Title, titleLimit))
	if updates := updateSummary(entry.Updates); updates != "" {
		line += ": " + updates
	}
	if withReasons {
		line += reasonSummary(entry.Reasons)
	}
	return line + decisionNote(entry)
}

func decisionNote(entry Entry) string {
	return fmt.Sprintf(" (decision %d)", entry.DecisionID)
}

func updateSummary(updates []string) string {
	shown := make([]string, 0, updateShown)
	for _, update := range updates[:min(len(updates), updateShown)] {
		shown = append(shown, safetext.Code(update, updateLimit))
	}
	summary := strings.Join(shown, ", ")
	if len(updates) > updateShown {
		summary += fmt.Sprintf(" and %d more", len(updates)-updateShown)
	}
	return summary
}

func reasonSummary(reasons []policy.Reason) string {
	if len(reasons) == 0 {
		return ""
	}
	shown := make([]string, 0, reasonLimit)
	for _, reason := range reasons[:min(len(reasons), reasonLimit)] {
		shown = append(shown, fmt.Sprintf("%s: %s", reason.Code, safetext.Code(reason.Detail, detailLimit)))
	}
	summary := ". Why: " + strings.Join(shown, "; ")
	if len(reasons) > reasonLimit {
		summary += fmt.Sprintf("; and %d more", len(reasons)-reasonLimit)
	}
	return summary
}

func securityLine(fix SecurityFix) string {
	advisory := safetext.Link(fix.Advisory.ID, fix.Advisory.URL, titleLimit)
	return fmt.Sprintf("%s (%s) in %s fixed by %s, %s%s", advisory, safetext.Line(string(fix.Advisory.Severity), titleLimit),
		safetext.Code(fix.Advisory.Package, titleLimit), pullLink(fix.Entry), outcomeText[fix.Entry.Outcome], decisionNote(fix.Entry))
}

func oldestLine(entry Entry) string {
	days := int(entry.Waiting / (hoursPerDay * time.Hour))
	return fmt.Sprintf("%s %s: waiting %d days, %s%s", pullLink(entry), safetext.Code(entry.Title, titleLimit), days, outcomeText[entry.Outcome], decisionNote(entry))
}

func changeLine(change Change) string {
	var what string
	switch change.Kind {
	case ChangeOpened:
		what = "opened, now " + outcomeText[change.Entry.Outcome]
	case ChangeClosed:
		what = "closed"
	case ChangeOutcome:
		what = fmt.Sprintf("was %s, now %s", outcomeText[change.Previous], outcomeText[change.Entry.Outcome])
	}
	return fmt.Sprintf("%s %s: %s%s", pullLink(change.Entry), safetext.Code(change.Entry.Title, titleLimit), what, decisionNote(change.Entry))
}

func (r Report) writeDeployments(text *strings.Builder) {
	switch r.Deployments.State {
	case DeploymentsKnown:
		writeSection(text, "Merged, failed or rolled back", len(r.Deployments.Items), "Nothing was deployed.", func(index int) string {
			deployment := r.Deployments.Items[index]
			pull := safetext.Link(fmt.Sprintf("%s#%d", deployment.Repository, deployment.Number), deployment.URL, titleLimit)
			evidence := safetext.Link("record", deployment.EvidenceURL, titleLimit)
			return fmt.Sprintf("%s %s: %s at %s UTC (%s)", pull, safetext.Code(deployment.Title, titleLimit), deployment.Result, deployment.At.UTC().Format(dateTimeLayout), evidence)
		})
	case DeploymentsFailed:
		_, _ = fmt.Fprintf(text, "## Merged, failed or rolled back\n\nThe deployment history could not be read: %s\n\n", safetext.Code(r.Deployments.Error, errorLimit))
	case DeploymentsUnavailable:
		text.WriteString("## Merged, failed or rolled back\n\nUnavailable: nothing records deployments yet, so this section cannot say what was merged.\n\n")
	}
}

func (r Report) writeHealth(text *strings.Builder) {
	text.WriteString("## Health\n\n")
	for _, health := range r.Health {
		name := safetext.Link(health.Repository, health.URL, titleLimit)
		last := "never"
		if health.LastSuccessAt != nil {
			last = health.LastSuccessAt.UTC().Format(dateTimeLayout) + " UTC"
		}
		line := fmt.Sprintf("- %s: last successful poll %s, %d polls succeeded and %d failed this week", name, last, health.Successes, health.Failures)
		if health.LastFailure != "" {
			line += ", the last error was " + safetext.Code(health.LastFailure, errorLimit)
		}
		if health.Problem != "" {
			line += ". **Problem: " + health.Problem + ".**"
		}
		text.WriteString(line + "\n")
	}
	_, _ = fmt.Fprintf(text, "\nRepositories covered: %d. The numbers come from the poll record in peephole's database.\n", len(r.Health))
}

func limitSize(text string) string {
	if len(text) <= issueSizeLimit {
		return text
	}
	cut := text[:issueSizeLimit]
	if newline := strings.LastIndex(cut, "\n"); newline > 0 {
		cut = cut[:newline]
	}
	return cut + truncationNotice
}

// Summary is the short text sent to a webhook. It links to the issue when there is one.
func (r Report) Summary(issueURL string) string {
	status := "healthy"
	if !r.Healthy() {
		status = "NOT healthy"
	}
	text := fmt.Sprintf("peephole %s: %s, %s", r.Period.Key(), status, r.counts())
	if r.DecisionCount == 0 {
		text = fmt.Sprintf("peephole %s: %s. A quiet week: no decisions were recorded.", r.Period.Key(), status)
	}
	if issueURL != "" {
		text += " Full report: " + issueURL
	}
	return text
}
