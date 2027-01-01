// Package comment renders a decision as the one comment peephole keeps on a pull request.
package comment

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	nameLimit   = 120
	detailLimit = 400
	noteLimit   = 400
	listLimit   = 25
	failedLimit = 10
	quoteLimit  = 600
	digestShown = 19

	momentLayout = "2006-01-02 15:04"

	shadowMode  = "Shadow mode: this is only a report, peephole merges nothing."
	approveMode = "peephole asks doorstep to merge this once it is safe."
)

var outcomeText = map[policy.Outcome]string{
	policy.Merge:       "safe to merge",
	policy.Hold:        "hold",
	policy.NeedsPerson: "needs a person",
}

// Render returns Markdown in which every text that came from the pull
// request, a registry or a reviewer sits in a code span.
func Render(decision policy.Decision, snapshot facts.Snapshot) Text {
	var top, text strings.Builder
	besideChange := 0
	write := func(format string, values ...any) { _, _ = fmt.Fprintf(&text, format, values...) }

	_, _ = fmt.Fprintf(&top, "### peephole: %s\n\n", outcomeText[decision.Outcome])
	_, _ = fmt.Fprintf(&top, "%s The code checks alone say: **%s**.\n\n", shadowMode, outcomeText[decision.CodeOutcome])
	_, _ = fmt.Fprintf(&top, "Commit %s into %s.\n", safetext.Code(decision.Subject.HeadSHA, nameLimit), safetext.Code(decision.Subject.BaseBranch, nameLimit))

	if len(decision.Reasons) > 0 {
		write("\n**Why**\n\n")
		for index, reason := range decision.Reasons {
			if index == listLimit {
				write("- and %d more\n", len(decision.Reasons)-listLimit)
				break
			}
			write("- %s (%s): %s\n", reason.Code, outcomeText[reason.Outcome], safetext.Code(reason.Detail, detailLimit))
			if reason.Code == policy.UnexpectedChange {
				besideChange = text.Len()
			}
		}
	}
	text.WriteString(renderFailures(snapshot))
	if len(decision.Notes) > 0 {
		write("\n**Also good to know**\n\n")
		for index, note := range decision.Notes {
			if index == listLimit {
				write("- and %d more\n", len(decision.Notes)-listLimit)
				break
			}
			write("- %s\n", safetext.Code(note, noteLimit))
		}
	}
	if len(snapshot.Updates) > 0 {
		write("\n**Updates**\n\n")
		for index, update := range snapshot.Updates {
			if index == listLimit {
				write("- and %d more\n", len(snapshot.Updates)-listLimit)
				break
			}
			write("- %s\n", describe(update))
		}
	}
	text.WriteString(renderActions(snapshot.Updates))
	text.WriteString(renderTools(snapshot.Updates))
	if len(snapshot.Removed) > 0 {
		write("\nGone from the build: %s\n", safetext.Code(strings.Join(snapshot.Removed, ", "), detailLimit))
	}
	text.WriteString(renderAdvisories(snapshot.Advisories, snapshot.Updates))
	if len(snapshot.Updates) == 0 {
		write("\n**The bot's own words, not verified**\n\n%s\n\n%s\n", safetext.Code(snapshot.Title, detailLimit), safetext.Code(snapshot.Description, quoteLimit))
	}
	writeRollback(write, snapshot.Rollback)
	return Text{top: top.String(), body: text.String(), policy: shorten(decision.PolicyVersion), besideChange: besideChange}
}

// renderFailures quotes what the author of the pull request, the update bot,
// wrote about its own failed checks.
func renderFailures(snapshot facts.Snapshot) string {
	var lines []string
	for _, check := range snapshot.Checks {
		if check.State == facts.CheckFailed && check.Explanation != "" && check.ReportedBy(snapshot.Author) {
			lines = append(lines, fmt.Sprintf("- %s: %s\n", safetext.Code(check.Name, nameLimit), safetext.Code(check.Explanation, detailLimit)))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	if more := len(lines) - failedLimit; more > 0 {
		lines = append(lines[:failedLimit], fmt.Sprintf("- and %d more\n", more))
	}
	return "\n**What the bot says about its own failed checks, not verified**\n\n" + strings.Join(lines, "")
}

// Text is a comment that lacks the number of its decision, so that it can be
// written before the decision is recorded. besideChange is where in the body
// the unexpected changes end, and zero if it names none.
type Text struct {
	top, body, policy string
	besideChange      int
}

// WithFix links the pull request that peephole proposed for the checksums an
// update left behind, under the unexpected changes. A comment that names no
// such change stays as it is.
func (t Text) WithFix(number int, address string) Text {
	if t.besideChange > 0 {
		link := safetext.Link(fmt.Sprintf("#%d", number), address, nameLimit)
		t.body = t.body[:t.besideChange] + "  - peephole proposed the checksums for this commit in " + link + ", for a person to review\n" + t.body[t.besideChange:]
	}
	return t
}

// WithMerging says that peephole asks for merges, and what came of it if
// anything did.
func (t Text) WithMerging(result string) Text {
	t.top = strings.Replace(t.top, shadowMode, approveMode, 1)
	if result != "" {
		t.top += "\n" + safetext.Code(result, detailLimit) + "\n"
	}
	return t
}

// WithUnanswered also says that reviewers keep ending without a verdict.
func (t Text) WithUnanswered(claims review.Unanswered) Text {
	t.top += fmt.Sprintf("\n**No verdict from a reviewer**\n\nRunners claimed the review of this commit and gave no verdict. Claims in a row without one: %d, the first on %s UTC. The update waits until there is a verdict.\n\n"+
		"Check the runner first: is it running, and what does its log say? If other updates get their verdicts, look for text in this update, such as in its release notes, that stops the reviewer.\n",
		claims.Claims, claims.Since.UTC().Format(momentLayout))
	return t
}

// Numbered returns the whole comment.
func (t Text) Numbered(logNumber int64) string {
	return fmt.Sprintf("%s%s\n<sub>Decision %d, policy %s. Replies to this comment are not read.</sub>\n", t.top, t.body, logNumber, t.policy)
}

func writeRollback(write func(string, ...any), report *facts.RollbackReport) {
	if report == nil {
		return
	}
	write("\n**Rollback**: %s\n\n", report.Result)
	if report.DeploysNothing {
		write("The policy says that nothing is deployed from the files that change.\n\n")
	}
	for index, reason := range report.Reasons {
		if index == listLimit {
			write("- and %d more\n", len(report.Reasons)-listLimit)
			return
		}
		write("- %s: %s\n", reason.Code, safetext.Code(strings.TrimPrefix(reason.Source+": "+reason.Detail, ": "), detailLimit))
	}
}

// Digest identifies a rendered comment, so that an unchanged one is not written again.
func Digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func describe(update facts.Update) string {
	before, after := update.OldVersion, update.NewVersion
	if before == after {
		before, after = shorten(update.OldDigest), shorten(update.NewDigest)
	}
	if before == "" {
		before = "new"
	}
	dated := "not confirmed by its registry"
	if !update.Release.FirstSeenAt.IsZero() {
		dated = "first seen " + update.Release.FirstSeenAt.UTC().Format(time.DateOnly)
	}
	if pinned := update.Release.PinnedAt; !update.Release.FirstSeenAt.IsZero() && !pinned.IsZero() && pinned.Before(update.Release.FirstSeenAt) {
		dated = "pinned " + pinned.UTC().Format(time.DateOnly) + ", " + dated
	}
	switch {
	case update.Release.SoaksFromReceipt():
		dated = "its registry received it " + update.Release.ReceivedAt.UTC().Format(time.DateOnly) + " and the soak counts from then, " + dated
	case update.Release.PublishedAt != nil:
		dated = "published " + update.Release.PublishedAt.UTC().Format(time.DateOnly)
	}
	if update.Release.UploadedAt != nil {
		dated = "uploaded " + update.Release.UploadedAt.UTC().Format(time.DateOnly)
	}
	if update.Release.SoaksFromReturn() {
		dated += ", gone for a time, nothing before " + update.Release.ReturnedAt.UTC().Format(time.DateOnly) + " counts"
	}
	if update.NotBuilt {
		dated += ", not built"
	}
	dated += lockAdvice(update)
	return fmt.Sprintf("%s%s%s %s to %s (%s, %s, %s)", safetext.Code(update.Package, nameLimit), inside(update), carriedBy(update), safetext.Code(before, nameLimit), safetext.Code(after, nameLimit), update.Datasource, update.Kind, dated)
}

// lockAdvice says who names a package of a lock file, and which other packages
// of the change it depends on. It is advice and decides nothing.
func lockAdvice(update facts.Update) string {
	if update.Datasource != facts.PyPI {
		return ""
	}
	advice := ", the project names it"
	if update.Indirect {
		advice = ", only other packages name it"
	}
	if len(update.Requires) > 0 {
		advice += ", depends on " + safetext.Code(strings.Join(update.Requires, ", "), nameLimit) + ", which moves too"
	}
	return advice
}

// inside names the action that pins this one in one of its own steps.
func inside(update facts.Update) string {
	if update.Inside == nil {
		return ""
	}
	return " inside " + safetext.Code(update.Inside.Action, nameLimit)
}

func shorten(digest string) string {
	return digest[:min(len(digest), digestShown)]
}
