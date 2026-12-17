package material

import (
	"fmt"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	contentsSame     = "the scanner found no difference in packages or programs"
	contentsBalance  = "vulnerabilities on %s: %s"
	contentsUnjudged = "the scanner left %d things unjudged, listed with the update"
)

var changeTexts = map[facts.ImageChangeKind]string{
	facts.PackagesAdded:   "%d packages were added (name@version) on %s",
	facts.PackagesRemoved: "%d packages are gone (name@version) on %s",
	facts.PackagesUpdated: "%d packages changed their version (name@old..new) on %s",
	facts.ProgramsGone:    "%d programs are gone on %s",
}

// addContents tells the reviewer what the scanner found when it compared the
// old image with the new one. For a rebuild it takes the place of release notes.
func addContents(material *review.Material, snapshot facts.Snapshot) {
	for _, update := range snapshot.Updates {
		scan, scanned := snapshot.Advisories.For(update)
		if !scanned || scan.Unscanned != "" {
			continue
		}
		add := func(text string, items []string, total int) {
			material.Contents = append(material.Contents, review.Content{Package: review.Visible(update.Package), Text: text, Items: items, Total: total})
		}
		if len(scan.Changes) == 0 {
			add(contentsSame, nil, 0)
		}
		for _, change := range scan.Changes {
			add(fmt.Sprintf(changeTexts[change.Kind], change.Total, strings.Join(change.Platforms, ", ")), change.Names, change.Total)
		}
		for _, balance := range scan.Balances {
			add(fmt.Sprintf(contentsBalance, balance.Platform, balance.Sentence()), nil, 0)
		}
		if len(scan.NotJudged) > 0 {
			add(fmt.Sprintf(contentsUnjudged, len(scan.NotJudged)), nil, 0)
		}
	}
}
