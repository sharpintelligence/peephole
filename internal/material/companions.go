package material

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

var (
	hunkStart     = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)`)
	leadingNum    = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+)*)`)
	commentMarks  = regexp.MustCompile(`(?:^|\s)(?:#|//|/\*|<!--|\{\{-?\s*/\*)`)
	nameContinues = regexp.MustCompile(`[\w.-]$`)
	tagContinues  = regexp.MustCompile(`^[\w.-]`)
)

// numbersOf returns the numbers a version starts with, which is how a chart
// or a test names a version that an image tag gives a suffix.
func numbersOf(tag string) string {
	match := leadingNum.FindStringSubmatch(tag)
	if match == nil {
		return ""
	}
	return match[1]
}

// everythingSearched reports whether the names and old versions are distinct
// enough for a search that finds nothing to mean anything.
func everythingSearched(updates []facts.Update) bool {
	for _, update := range updates {
		versioned := onlyDigest(update) || len(strings.Split(numbersOf(update.OldVersion), ".")) >= versionComponents
		if len(path.Base(update.Package)) < shortestName || !versioned {
			return false
		}
	}
	return len(updates) > 0
}

type position struct {
	path string
	line int
}

// changedLines returns where the new lines of a diff are.
func changedLines(diff []review.FileDiff) map[position]bool {
	changed := map[position]bool{}
	for _, file := range diff {
		number := 0
		for line := range strings.SplitSeq(file.Patch, "\n") {
			if start := hunkStart.FindStringSubmatch(line); start != nil {
				number, _ = strconv.Atoi(start[1])
				continue
			}
			switch {
			case strings.HasPrefix(line, "+"):
				changed[position{file.Path, number}] = true
				number++
			case !strings.HasPrefix(line, "-") && !strings.HasPrefix(line, `\`):
				number++
			}
		}
	}
	return changed
}

func holdsPin(changed map[position]bool, name string) bool {
	for place := range changed {
		if place.path == name {
			return true
		}
	}
	return false
}

// sayMore reports whether the lines hold anything besides the changed pins
// that somebody has to read: another mention or a comment.
func (f fileMentions) sayMore(wanted needles, changed map[position]bool) bool {
	for _, line := range f.lines {
		mentioned := wanted.relevanceOf(line.Text) > unrelated && !changed[position{line.Path, line.Line}]
		if mentioned || commentMarks.MatchString(line.Text) {
			return true
		}
	}
	return false
}

// oldPins finds what still pins the content an image had before the update.
func oldPins(name, content string, updates []facts.Update) []review.Obstacle {
	var found []review.Obstacle
	for _, update := range updates {
		if !strings.Contains(content, update.OldDigest) && !strings.Contains(content, update.Package+":"+update.OldVersion) {
			continue
		}
		number := 0
		for line := range strings.SplitSeq(content, "\n") {
			number++
			if pinsOldContent(line, update) {
				found = append(found, review.Obstacle{Kind: review.PinLeftBehind, Detail: review.Visible(fmt.Sprintf(stillPinned, name, number, update.Package))})
			}
		}
	}
	return found
}

func pinsOldContent(line string, update facts.Update) bool {
	if update.OldDigest != "" && update.OldDigest != update.NewDigest && strings.Contains(line, update.OldDigest) {
		return true
	}
	if update.OldVersion == "" || onlyDigest(update) {
		return false
	}
	before, after, found := strings.Cut(line, update.Package+":"+update.OldVersion)
	return found && !nameContinues.MatchString(before) && !tagContinues.MatchString(after)
}
