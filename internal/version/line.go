package version

import (
	"regexp"
	"slices"
)

const (
	fewestComponents = 2
	versionPrefix    = 1
)

// leadingZero finds dates such as 22.04 or 2026.05.1, which count months and no releases.
var leadingZero = regexp.MustCompile(`^[vV]?(?:\d+\.)*0\d`)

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

// HasLine reports whether a version can name one release of a line, such as
// 1.2.3, v1.2.3-alpine or 18.6. Others, such as 18, 22.04 or latest, have
// nothing to compare.
func HasLine(text string) bool {
	_, _, found := lineOf(text)
	return found
}

// NewerInLine returns the tags that are a higher release than current in the
// same line, written the same way and with exactly the same suffix, the highest
// first. The line of 1.2.3 is 1.2. The line of 18.6 is 18, unless the tags have
// a third number for it, such as 18.6.1: then 18.6 moves with these releases and
// nothing is newer. A tag that is written differently is never newer. All tags
// of the image have to be given at once.
func NewerInLine(current string, tags []string) []string {
	own, from, found := lineOf(current)
	if !found || slices.ContainsFunc(tags, func(tag string) bool { return extends(own, from, tag) }) {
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

// extends reports whether a tag has a third number for a version of two, with
// the same suffix or none. A longer version is never equal to the first two. A v in front makes no difference here.
func extends(own line, current Version, tag string) bool {
	other, parsed, valid := lineOf(tag)
	return valid && other.count > fewestComponents && slices.Equal(parsed.numbers[:fewestComponents], current.numbers) && (other.suffix == own.suffix || other.suffix == "")
}
