package version

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const (
	fewestComponents = 2
	versionPrefix    = 1
	marks            = "vV"
	dot              = "."
	dash             = "-"
)

// leadingZero finds dates such as 22.04 or 2026.05.1, which count months and no releases.
var leadingZero = regexp.MustCompile(`^[vV]?(?:\d+\.)*0\d`)

var onlyNumbers = regexp.MustCompile(`^[vV]?\d+(?:\.\d+)*$`)

// line is what versions of the same release line share: how they start, how
// many numbers they have, the first of them, and the whole suffix. Versions
// with three numbers or more also share the second.
type line struct {
	prefix string
	count  int
	major  int64
	minor  int64
	suffix string
}

func lineOf(text string) (line, Version, bool) {
	parsed, valid := Parse(text)
	if !valid || len(parsed.numbers) < fewestComponents || leadingZero.MatchString(text) {
		return line{}, Version{}, false
	}
	own := line{count: len(parsed.numbers), major: parsed.numbers[majorComponent], suffix: parsed.suffix}
	if text[0] == 'v' || text[0] == 'V' {
		own.prefix = text[:versionPrefix]
	}
	if own.count > fewestComponents {
		own.minor = parsed.numbers[minorComponent]
	}
	return own, parsed, true
}

// WithoutMark returns a version without the v in front.
func WithoutMark(text string) string {
	return strings.TrimLeft(text, marks)
}

// SameLine reports whether two versions are releases of one line.
func SameLine(first, second string) bool {
	one, _, found := lineOf(first)
	other, _, alsoFound := lineOf(second)
	return found && alsoFound && one == other
}

// HasLine reports whether a version can name one release of a line, such as
// 1.2.3, v1.2.3-alpine or 18.6. Others, such as 18, 22.04 or latest, have
// nothing to compare.
func HasLine(text string) bool {
	_, _, found := lineOf(text)
	return found
}

// LinePrefix is how every version starts that is in the line of text, and also
// every one that shows that a version of two numbers moves. It is empty for
// what has no line.
func LinePrefix(text string) string {
	own, _, found := lineOf(text)
	if !found {
		return ""
	}
	numbers := strings.SplitN(strings.TrimPrefix(text, own.prefix), dot, own.count)
	shared := majorComponent + 1
	if own.count > fewestComponents {
		shared = minorComponent + 1
	}
	return own.prefix + strings.Join(numbers[:shared], dot) + dot
}

// LineName is the same for all versions of a line and different for others. It
// is empty for what has no line.
func LineName(text string) string {
	own, _, found := lineOf(text)
	if !found {
		return ""
	}
	return fmt.Sprintf("%s*%s (%d numbers)", LinePrefix(text), own.suffix, own.count)
}

// InLine returns the tags in the line of current.
func InLine(current string, tags []string) []string {
	var found []string
	for _, tag := range tags {
		if SameLine(current, tag) {
			found = append(found, tag)
		}
	}
	return found
}

// NewerInLine returns the tags that are a higher release than current in the
// same line, written the same way and with exactly the same suffix, the highest
// first. The line of 1.2.3 is 1.2. The line of 18.6 is 18, unless another tag
// shows that 18.6 moves: one with a dot and more behind it, such as 18.6.1, or
// one that ends in it behind another version, such as 2.0-18.6. Then nothing is
// newer. A tag that is written differently is never newer. All tags
// of the image have to be given at once.
func NewerInLine(current string, tags []string) []string {
	own, from, found := lineOf(current)
	if !found || TwoNumbers(current) && slices.ContainsFunc(tags, func(tag string) bool { return showsMove(current, own.suffix, tag) }) {
		return nil
	}
	type candidate struct {
		tag    string
		parsed Version
	}
	var newer []candidate
	for _, tag := range tags {
		if other, parsed, valid := lineOf(tag); valid && other == own && parsed.Compare(from) > 0 {
			newer = append(newer, candidate{tag, parsed})
		}
	}
	slices.SortFunc(newer, func(first, second candidate) int { return second.parsed.Compare(first.parsed) })
	var names []string
	for _, other := range newer {
		names = append(names, other.tag)
	}
	return slices.Compact(names)
}

// showsMove reports whether a tag shows that one of two numbers moves. Before
// the dash only a version counts. An architecture or another word there is
// another name for the same release.
func showsMove(current, suffix, tag string) bool {
	whole := strings.TrimLeft(current, marks)
	numbers := strings.TrimSuffix(whole, suffix)
	isBehindVersion := func(ending string) bool {
		front, found := strings.CutSuffix(tag, dash+ending)
		return found && onlyNumbers.MatchString(front)
	}
	return strings.HasPrefix(strings.TrimLeft(tag, marks), numbers+dot) || isBehindVersion(whole) || isBehindVersion(numbers)
}

// TwoNumbers reports whether a version has a line and two numbers, such as 18.6.
func TwoNumbers(text string) bool {
	own, _, found := lineOf(text)
	return found && own.count == fewestComponents
}
