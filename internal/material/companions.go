package material

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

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
// spelling of its name, or to its old digest, which for an action is its
// commit. The old hash of a Go module may stay in go.sum, where it pins nothing.
func oldPins(name string, content []byte, updates []facts.Update) []review.Obstacle {
	var found []review.Obstacle
	report := func(line int, update facts.Update) {
		place := name
		if line > 0 {
			place += ":" + strconv.Itoa(line)
		}
		obstacle := review.Obstacle{Kind: review.PinLeftBehind, Detail: review.Visible(fmt.Sprintf(stillPinned, place, update.Package))}
		if !slices.Contains(found, obstacle) {
			found = append(found, obstacle)
		}
	}
	pins := change.Pins(name, content)
	lines := strings.Split(string(content), "\n")
	scalars := sync.OnceValue(func() []string { return change.Scalars(name, content) })
	for _, update := range updates {
		for _, pin := range pins {
			if pinsOldTag(pin, update) {
				report(pin.Line, update)
			}
		}
		if update.Datasource == facts.GitHubActions {
			for number, line := range lines {
				if namesOldAction(line, update) {
					report(number+1, update)
				}
			}
		}
		if update.OldDigest == "" || update.OldDigest == update.NewDigest || update.Datasource == facts.Go {
			continue
		}
		old, written := hexOf(update.OldDigest), false
		for number, line := range lines {
			if strings.Contains(line, old) {
				report(number+1, update)
				written = true
			}
		}
		if !written && slices.ContainsFunc(scalars(), func(text string) bool { return strings.Contains(text, old) }) {
			report(0, update)
		}
	}
	return found
}

// canHideOldPin reports whether a file has both the last part of an image's
// name and its old version, as written or as a YAML parser reads them, and
// merges that the search for pins does not follow. Updates that only change a
// digest do not count.
func canHideOldPin(name string, content []byte, updates []facts.Update) bool {
	if !change.HasUnfollowedMerge(name, content) {
		return false
	}
	texts := append(change.Scalars(name, content), string(content))
	has := func(wanted string) bool {
		return slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(text, wanted) })
	}
	return slices.ContainsFunc(updates, func(update facts.Update) bool {
		return update.OldVersion != "" && !onlyDigest(update) && has(update.OldVersion) && has(path.Base(update.Package))
	})
}

// hexOf returns a digest the way some files write it, without its algorithm.
// Every other spelling contains it.
func hexOf(digest string) string {
	return digest[strings.IndexByte(digest, ':')+1:]
}

// pinsOldTag compares tags. oldPins finds a digest wherever it stands.
func pinsOldTag(pin change.Pin, update facts.Update) bool {
	if !update.Datasource.SamePackage(pin.Name, update.Package) {
		return false
	}
	return update.OldVersion != "" && !onlyDigest(update) && pin.Tag == update.OldVersion
}

// namesOldAction finds an action by its old tag, which other files and tools
// use where no commit is needed.
func namesOldAction(line string, update facts.Update) bool {
	_, after, found := strings.Cut(strings.ToLower(line), strings.ToLower(update.Package+"@"+update.OldVersion))
	return found && (after == "" || !strings.ContainsAny(after[:1], "0123456789.-"))
}
