package policy

import "fmt"

// staleImages finds images that a chart left behind: the repository pins them
// to what the old chart used, and the new one uses something else.
func (e examination) staleImages() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		for _, stale := range update.StaleImages {
			found = append(found, fmt.Sprintf("%s:%d still has the image tag %s of the chart %s %s, and %s uses %s", stale.Path, stale.Line, stale.Tag, update.Package, update.OldVersion, update.NewVersion, stale.Default))
		}
	}
	return found
}
