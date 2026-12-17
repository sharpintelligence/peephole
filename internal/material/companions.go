package material

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

var (
	leadingNumbers = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+)*)`)

	// belongsTogether finds the lines of a changed file that can say what has
	// to move with a pin: comments, versions, images and charts.
	belongsTogether = regexp.MustCompile(`(?i)#|//|/\*|<!--|\d\.\d|sha256:|(?:image|repository|registry|chart|version|revision|tag|digest|newname)["']?\s*:`)
)

// numbersOf returns the numbers a version starts with, which is how a chart
// or a test names a version that an image tag gives a suffix.
func numbersOf(tag string) string {
	match := leadingNumbers.FindStringSubmatch(tag)
	if match == nil {
		return ""
	}
	return match[1]
}

// oldPins finds what still pins an updated image to its old version, in any
// spelling of its name, or to its old digest. The old hash of a Go module may
// stay in go.sum, where it pins nothing.
func oldPins(name string, content []byte, updates []facts.Update) []review.Obstacle {
	var found []review.Obstacle
	report := func(line int, update facts.Update) {
		obstacle := review.Obstacle{Kind: review.PinLeftBehind, Detail: review.Visible(fmt.Sprintf(stillPinned, name, line, update.Package))}
		if !slices.Contains(found, obstacle) {
			found = append(found, obstacle)
		}
	}
	pins := change.Pins(name, content)
	for _, update := range updates {
		for _, pin := range pins {
			if pinsOldTag(pin, update) {
				report(pin.Line, update)
			}
		}
		if update.OldDigest == "" || update.OldDigest == update.NewDigest || update.Datasource == facts.Go {
			continue
		}
		number, old := 0, hexOf(update.OldDigest)
		for line := range strings.SplitSeq(string(content), "\n") {
			if number++; strings.Contains(line, old) {
				report(number, update)
			}
		}
	}
	return found
}

// hexOf returns a digest the way some files write it, without its algorithm.
// Every other spelling contains it.
func hexOf(digest string) string {
	return digest[strings.IndexByte(digest, ':')+1:]
}

// pinsOldTag compares tags. A digest is found wherever it stands.
func pinsOldTag(pin change.Pin, update facts.Update) bool {
	if !update.Datasource.SamePackage(pin.Name, update.Package) {
		return false
	}
	return update.OldVersion != "" && !onlyDigest(update) && pin.Tag == update.OldVersion
}
