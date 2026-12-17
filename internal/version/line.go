package version

import "slices"

const (
	lineComponents = 3
	versionPrefix  = 1
)

// line is what versions of the same release line share: how they start, how
// many numbers they have, the first two of them, and the whole suffix.
type line struct {
	prefix string
	count  int
	major  int64
	minor  int64
	suffix string
}

func lineOf(text string) (line, Version, bool) {
	parsed, valid := Parse(text)
	if !valid || len(parsed.numbers) < lineComponents {
		return line{}, Version{}, false
	}
	prefix := ""
	if text[0] == 'v' || text[0] == 'V' {
		prefix = text[:versionPrefix]
	}
	return line{prefix: prefix, count: len(parsed.numbers), major: parsed.numbers[majorComponent], minor: parsed.numbers[minorComponent], suffix: parsed.suffix}, parsed, true
}

// HasLine reports whether a version names one release of a line, such as 1.2.3
// or v1.2.3-alpine. Others, such as 1.2 or latest, have nothing to compare.
func HasLine(text string) bool {
	_, _, found := lineOf(text)
	return found
}

// NewerInLine returns the tags that are a higher release than current with the
// same major and minor version, written the same way and with exactly the same
// suffix, the highest first. A tag that is written differently is never newer.
func NewerInLine(current string, tags []string) []string {
	own, from, found := lineOf(current)
	if !found {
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
