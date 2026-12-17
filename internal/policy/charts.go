package policy

import (
	"fmt"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// defaultTexts say only what was read in both versions of a chart.
var defaultTexts = map[facts.DefaultOf]string{
	facts.DefaultTag:        "the chart's default image moved from %s to %s",
	facts.DefaultAppVersion: "the chart names this image without a tag, and its appVersion moved from %s to %s",
	facts.DefaultVersion:    "the chart names this image without a tag and has no appVersion, and its version moved from %s to %s",
}

// staleImages finds images that a chart left behind: the repository pins them
// to the default of the old chart, and the new one has another.
func (e examination) staleImages() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		for _, stale := range update.StaleImages {
			found = append(found, fmt.Sprintf("%s:%d still has the image tag %s beside the chart %s; %s", stale.Path, stale.Line, stale.Tag, update.Package, fmt.Sprintf(defaultTexts[stale.Of], stale.Old, stale.New)))
		}
	}
	return found
}
