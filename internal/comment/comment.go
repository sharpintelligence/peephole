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
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	nameLimit   = 120
	detailLimit = 400
	noteLimit   = 400
	listLimit   = 25
	quoteLimit  = 600
	digestShown = 19
)

var outcomeText = map[policy.Outcome]string{
	policy.Merge:       "safe to merge",
	policy.Hold:        "hold",
	policy.NeedsPerson: "needs a person",
}

// Render returns Markdown in which every text that came from the pull
// request, a registry or a reviewer sits in a code span.
func Render(decision policy.Decision, snapshot facts.Snapshot) Text {
	var text strings.Builder
	write := func(format string, values ...any) { _, _ = fmt.Fprintf(&text, format, values...) }

	write("### peephole: %s\n\n", outcomeText[decision.Outcome])
	write("Shadow mode: this is only a report, peephole merges nothing. The code checks alone say: **%s**.\n\n", outcomeText[decision.CodeOutcome])
	write("Commit %s into %s.\n", safetext.Code(decision.Subject.HeadSHA, nameLimit), safetext.Code(decision.Subject.BaseBranch, nameLimit))

	if len(decision.Reasons) > 0 {
		write("\n**Why**\n\n")
		for index, reason := range decision.Reasons {
			if index == listLimit {
				write("- and %d more\n", len(decision.Reasons)-listLimit)
				break
			}
			write("- %s (%s): %s\n", reason.Code, outcomeText[reason.Outcome], safetext.Code(reason.Detail, detailLimit))
		}
	}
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
	if len(snapshot.Removed) > 0 {
		write("\nGone from the build: %s\n", safetext.Code(strings.Join(snapshot.Removed, ", "), detailLimit))
	}
	text.WriteString(renderAdvisories(snapshot.Advisories))
	if len(snapshot.Updates) == 0 {
		write("\n**The bot's own words, not verified**\n\n%s\n\n%s\n", safetext.Code(snapshot.Title, detailLimit), safetext.Code(snapshot.Description, quoteLimit))
	}
	writeRollback(write, snapshot.Rollback)
	return Text{body: text.String(), policy: shorten(decision.PolicyVersion)}
}

// Text is a comment that lacks the number of its decision, so that it can be
// written before the decision is recorded.
type Text struct{ body, policy string }

// Numbered returns the whole comment.
func (t Text) Numbered(logNumber int64) string {
	return fmt.Sprintf("%s\n<sub>Decision %d, policy %s. Replies to this comment are not read.</sub>\n", t.body, logNumber, t.policy)
}

func writeRollback(write func(string, ...any), report *facts.RollbackReport) {
	if report == nil {
		return
	}
	write("\n**Rollback**: %s\n\n", report.Result)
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
	if update.Release.PublishedAt != nil {
		dated = "published " + update.Release.PublishedAt.UTC().Format(time.DateOnly)
	}
	if update.NotBuilt {
		dated += ", not built"
	}
	return fmt.Sprintf("%s %s to %s (%s, %s, %s)", safetext.Code(update.Package, nameLimit), safetext.Code(before, nameLimit), safetext.Code(after, nameLimit), update.Datasource, update.Kind, dated)
}

func shorten(digest string) string {
	return digest[:min(len(digest), digestShown)]
}
