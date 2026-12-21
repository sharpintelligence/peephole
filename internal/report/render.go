package report

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	titleLimit       = 120
	detailLimit      = 200
	categoryLimit    = 60
	reasonLimit      = 3
	hoursPerDay      = 24
	dateTimeLayout   = "2006-01-02 15:04"
	issueSectionSize = 20
	issueSizeLimit   = 60000
	truncationNotice = "\n\nThe report was cut here because GitHub limits the size of an issue. `peephole report` prints all of it.\n"
)

var outcomeText = map[policy.Outcome]string{
	policy.Merge:       "would merge",
	policy.Hold:        "hold",
	policy.NeedsPerson: "needs a person",
}

// RenderOptions limit how much a rendering shows. Zero means no limit.
type RenderOptions struct {
	SectionLines int
	Size         int
}

// IssueRendering is what fits in a GitHub issue. The command prints without limits.
var IssueRendering = RenderOptions{SectionLines: issueSectionSize, Size: issueSizeLimit}

// Title is the heading of the report of a week, and the title of its issue
// when every week has its own.
func (r Report) Title() string {
	return StandingTitle + " " + r.Period.Key()
}

// Marker starts the body of the issue, so that the issue of a week can be recognised.
func (r Report) Marker() string {
	return markerPrefix + r.Period.Key() + markerSuffix
}

func (r Report) mode() string {
	if len(r.Merging) == 0 {
		return "peephole runs in shadow mode: it decides and reports, and merges nothing."
	}
	return "peephole asks doorstep to merge what it approves in " + strings.Join(r.Merging, ", ") + ". Everywhere else it merges nothing."
}

// Markdown renders the whole report. The first line under the title is the
// health. Every other line names the pull request or advisory it is about
// and links to it; text from upstream sits in code spans.
func (r Report) Markdown(options RenderOptions) string {
	var text strings.Builder
	fmt.Fprintf(&text, "%s\n# %s\n\n%s\n\n", r.Marker(), r.Title(), r.Health.Line())
	fmt.Fprintf(&text, "From %s to %s UTC. Generated %s UTC. %s\n\n",
		r.Period.Start.Format(dateTimeLayout), r.Period.End.Add(-time.Minute).Format(dateTimeLayout), r.GeneratedAt.UTC().Format(dateTimeLayout), r.mode())
	fmt.Fprintf(&text, "%s\n\n", r.counts())
	if r.quiet() {
		text.WriteString("A quiet week: no decision changed and no pull request opened or closed. This report is published anyway, so that a week without it means something broke.\n\n")
	}

	text.WriteString("# State at the end of the week\n\nEvery open pull request is listed once, under the outcome of its newest decision.\n\n")
	writeSection(&text, options, "Would have merged", len(r.WouldMerge), "Nothing is waiting to merge.", func(index int) string {
		return entryLine(r.WouldMerge[index], false)
	})
	writeSection(&text, options, "Held, and why", len(r.Held), "Nothing is held.", func(index int) string {
		return entryLine(r.Held[index], true)
	})
	writeSection(&text, options, "Needs a person", len(r.NeedsPerson), "Nothing needs a person.", func(index int) string {
		return entryLine(r.NeedsPerson[index], true)
	})
	writeSection(&text, options, "Reviews that end without a verdict", len(r.Silent), "No review keeps ending without a verdict.", func(index int) string {
		return silenceLine(r.Silent[index])
	})
	if len(r.Silent) > 0 {
		text.WriteString("Check the runner first. If other updates get their verdicts, look for text in these updates that stops the reviewer.\n\n")
	}
	r.writeSecurity(&text, options)
	writeSection(&text, options, "Oldest waiting", len(r.Oldest), "No update is waiting.", func(index int) string {
		return oldestLine(r.Oldest[index])
	})

	text.WriteString("# Events of the week\n\n")
	writeSection(&text, options, "What changed", len(r.Changes), "Nothing changed.", func(index int) string {
		return changeLine(r.Changes[index])
	})
	r.writeDeployments(&text, options)
	r.writeHealth(&text)
	return limitSize(text.String(), options.Size)
}

func (r Report) counts() string {
	return fmt.Sprintf("At the end of the week: %d would have merged, %d held, %d need a person. During the week: %d pull requests had %d decisions that differed from the one before, and %d pull requests were opened, closed or changed outcome.",
		len(r.WouldMerge), len(r.Held), len(r.NeedsPerson), r.Activity.PullRequests, r.Activity.Changes, len(r.Changes))
}

func (r Report) quiet() bool {
	return r.Activity.Changes == 0 && len(r.Changes) == 0
}

func writeSection(text *strings.Builder, options RenderOptions, heading string, count int, empty string, line func(index int) string) {
	fmt.Fprintf(text, "## %s (%d)\n\n", heading, count)
	if count == 0 {
		fmt.Fprintf(text, "%s\n\n", empty)
		return
	}
	shown := count
	if options.SectionLines > 0 {
		shown = min(count, options.SectionLines)
	}
	for index := range shown {
		fmt.Fprintf(text, "- %s\n", line(index))
	}
	if count > shown {
		fmt.Fprintf(text, "- and %d more: `peephole report` prints them all\n", count-shown)
	}
	text.WriteString("\n")
}

func pullLink(entry Entry) string {
	return safetext.Link(fmt.Sprintf("%s#%d", entry.Repository, entry.Number), entry.URL, titleLimit)
}

func entryName(entry Entry) string {
	return pullLink(entry) + " " + safetext.Code(entry.Title, titleLimit)
}

func entryLine(entry Entry, withReasons bool) string {
	line := entryName(entry)
	if withReasons {
		line += reasonSummary(entry.Reasons)
	}
	return line + decisionNote(entry)
}

func decisionNote(entry Entry) string {
	return fmt.Sprintf(" (decision %d)", entry.DecisionID)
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

func (r Report) writeSecurity(text *strings.Builder, options RenderOptions) {
	security := r.Security
	empty := "The scanner reports no fixed advisory for the open image and Go module updates."
	switch {
	case security.Updates == 0:
		empty = "No open update is an image or a Go module update, so there is nothing to scan."
	case security.Unscanned == security.Updates:
		empty = fmt.Sprintf("Not scanned: no scan has reported on the %d open image and Go module updates, so nothing is known about their advisories.", security.Updates)
	case security.Unscanned > 0:
		empty = fmt.Sprintf("The scanner reports no fixed advisory. Not scanned: %d of %d open image and Go module updates.", security.Unscanned, security.Updates)
	}
	writeSection(text, options, "Security fixes the scanner reports", len(security.Fixes), empty, func(index int) string {
		return securityLine(security.Fixes[index])
	})
	if len(security.Fixes) > 0 {
		text.WriteString("What the scanner reports as fixed is information, not proof.\n\n")
	}
	if len(security.Fixes) > 0 && security.Unscanned > 0 {
		fmt.Fprintf(text, "Not scanned: %d of %d open image and Go module updates, which may fix more.\n\n", security.Unscanned, security.Updates)
	}
	if security.Lost > 0 || security.NotJudged > 0 {
		fmt.Fprintf(text, "Something disappeared from the image in %d updates, and the scanner could not establish everything for %d. The pull requests have the details.\n\n", security.Lost, security.NotJudged)
	}
}

func securityLine(fix SecurityFix) string {
	advisory := safetext.Link(fix.Advisory.ID, fix.Advisory.URL, titleLimit)
	return fmt.Sprintf("%s (%s) in %s, reported as fixed by %s, %s%s", advisory, safetext.Line(string(fix.Advisory.Severity), titleLimit),
		safetext.Code(fix.Advisory.Package, titleLimit), pullLink(fix.Entry), outcomeText[fix.Entry.Outcome], decisionNote(fix.Entry))
}

func oldestLine(entry Entry) string {
	days := int(entry.Waiting / (hoursPerDay * time.Hour))
	return fmt.Sprintf("%s %s: waiting %d days, %s%s", pullLink(entry), safetext.Code(entry.Title, titleLimit), days, outcomeText[entry.Outcome], decisionNote(entry))
}

func silenceLine(silence Silence) string {
	return fmt.Sprintf("%s: claims without a verdict: %d, the first on %s UTC%s", entryName(silence.Entry), silence.Claims.Claims, silence.Claims.Since.UTC().Format(dateTimeLayout), decisionNote(silence.Entry))
}

func changeLine(change Change) string {
	var what string
	switch change.Kind {
	case ChangeOpened:
		what = "opened, now " + outcomeText[change.Entry.Outcome]
	case ChangeClosed:
		what = "closed, last decision: " + outcomeText[change.Entry.Outcome]
	case ChangeOutcome:
		what = fmt.Sprintf("was %s, now %s", outcomeText[change.Previous], outcomeText[change.Entry.Outcome])
	}
	return fmt.Sprintf("%s %s: %s%s", pullLink(change.Entry), safetext.Code(change.Entry.Title, titleLimit), what, decisionNote(change.Entry))
}

func (r Report) writeDeployments(text *strings.Builder, options RenderOptions) {
	const heading = "Merged, failed or rolled back"
	switch r.Deployments.State {
	case DeploymentsKnown:
		writeSection(text, options, heading, len(r.Deployments.Items), "Nothing was deployed.", func(index int) string {
			deployment := r.Deployments.Items[index]
			pull := safetext.Link(fmt.Sprintf("%s#%d", deployment.Repository, deployment.Number), deployment.URL, titleLimit)
			evidence := safetext.Link("record", deployment.EvidenceURL, titleLimit)
			return fmt.Sprintf("%s %s: %s at %s UTC (%s)", pull, safetext.Code(deployment.Title, titleLimit), deployment.Result, deployment.At.UTC().Format(dateTimeLayout), evidence)
		})
	case DeploymentsFailed:
		fmt.Fprintf(text, "## %s\n\nNot known: the deployment history could not be read. The log has the reason.\n\n", heading)
	case DeploymentsUnavailable:
		fmt.Fprintf(text, "## %s\n\nUnavailable: nothing records deployments yet, so this section cannot say what was merged.\n\n", heading)
	}
}

func (r Report) writeHealth(text *strings.Builder) {
	text.WriteString("## Health\n\n")
	for _, health := range r.Health.Repositories {
		name := safetext.Link(health.Repository, health.URL, titleLimit)
		last := "never"
		if health.LastSuccessAt != nil {
			last = health.LastSuccessAt.UTC().Format(dateTimeLayout) + " UTC"
		}
		fmt.Fprintf(text, "- %s: last successful poll %s, %d polls succeeded, a successful poll in %d of %d hours, longest gap %d hours%s\n",
			name, last, health.Successes, health.HoursWithSuccess, health.WindowHours, health.LongestGapHours, failureSummary(health.Failures))
	}
	if len(r.Health.Reasons) > 0 {
		fmt.Fprintf(text, "\n%s\n", r.Health.Line())
	}
	fmt.Fprintf(text, "\nRepositories covered: %d. The numbers come from the poll record in peephole's database. Failures are counted by category; the log has the details.\n", len(r.Health.Repositories))
}

func failureSummary(failures map[string]int) string {
	if len(failures) == 0 {
		return ", none failed"
	}
	categories := make([]string, 0, len(failures))
	for category := range failures {
		categories = append(categories, category)
	}
	slices.Sort(categories)
	parts := make([]string, 0, len(categories))
	for _, category := range categories {
		parts = append(parts, fmt.Sprintf("%s %d", safetext.Code(category, categoryLimit), failures[category]))
	}
	return ", failed: " + strings.Join(parts, ", ")
}

func limitSize(text string, limit int) string {
	if limit == 0 || len(text) <= limit {
		return text
	}
	cut := text[:limit]
	if newline := strings.LastIndex(cut, "\n"); newline > 0 {
		cut = cut[:newline]
	}
	return cut + truncationNotice
}

// IssueNote says what became of the issue with the full report, for the summary.
type IssueNote struct {
	URL    string
	Failed bool
}

// Summary is the short text sent to a webhook. It starts with the health,
// always has the counts, and links to the issue or says that there is none.
func (r Report) Summary(note IssueNote) string {
	text := fmt.Sprintf("peephole %s: %s %s", r.Period.Key(), r.Health.Line(), r.counts())
	switch {
	case note.URL != "":
		text += " Full report: " + note.URL
	case note.Failed:
		text += " The issue with the full report could not be published."
	}
	return text
}
