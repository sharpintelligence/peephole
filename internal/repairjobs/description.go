package repairjobs

import (
	"fmt"
	"strings"

	"github.com/sharpintelligence/peephole/internal/repair"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const maxShownReason = 300

// description tells people what the pull request is. An agent wrote the
// summary and strangers the reasons, so both are shown as code.
func description(bot repair.Order, summary string) string {
	var text strings.Builder
	fmt.Fprintf(&text, "This is #%d with a repair by a coding agent, in one commit. Merge this one and not #%d.\n\n**What spoke against the update**\n\n", bot.Number, bot.Number)
	for _, reason := range bot.Reasons {
		fmt.Fprintf(&text, "- %s\n", safetext.Code(reason, maxShownReason))
	}
	fmt.Fprintf(&text, "\n**What the agent says it changed**\n\n%s\n\nIt was made from commit %s. peephole judges it like any other update.\n", safetext.Code(summary, len(summary)), safetext.Code(bot.HeadSHA, len(bot.HeadSHA)))
	return text.String()
}
