package action

import (
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	rangeSeparator    = ","
	versionComponents = 3
)

// versionLimit reads one limit. Behind the numbers it admits a sign for any
// number, as in 9.x, and the suffixes that advisories are known to have: a word
// for a pre-release or a patch with one number, the date of a nightly build, and
// a commit of a Go module. Anything else could be a second limit.
var versionLimit = regexp.MustCompile(`(?i)^\s*(<=|>=|<|>|=)\s*v?([0-9]+(?:\.[0-9]+){0,3})` +
	`(-(?:alpha|beta|canary|dev|ea|latest|m|milestone|p|preview|rc)(?:[.-]?[0-9]+)?(?:\.0\.[0-9]{14}-[0-9a-f]{12})?` +
	`|-nightly-[0-9]{8}(?:\.[0-9]+)?|\.[x*+])?\s*$`)

// holdsFor has the results of a comparison with which each operator holds.
var holdsFor = map[string][]int{"<": {-1}, "<=": {-1, 0}, ">": {1}, ">=": {0, 1}, "=": {0}}

// reach says whether a version is in a range. A range that cannot be read is
// unknown, and an entry with one counts as new, because nobody can say that the
// old version had it too.
type reach int

const (
	outside reach = iota
	unknown
	inside
)

// reachOf compares a version with the limits of a range. Between commas GitHub
// writes the two ends of one range, but maintainers also write one limit or one
// range for each release line. The version is inside if every limit holds, and
// outside if no part of the list can cover it. Otherwise it depends on what the
// comma means, and that is unknown.
func reachOf(versions, current string) reach {
	limits, readable := readLimits(versions)
	parsed, ordered := version.Parse(current)
	if !readable || !ordered {
		return unknown
	}
	lowest, highest := inside, outside
	for _, part := range partsOf(limits) {
		covered := inside
		for _, limit := range part {
			covered = min(covered, limit.reaches(parsed))
		}
		lowest, highest = min(lowest, covered), max(highest, covered)
	}
	if lowest == highest {
		return lowest
	}
	return unknown
}

// limit is one end of a range. Its numbers are kept as they are written, and
// filled up so that 41 and 41.0.0 are the same version.
type limit struct {
	operator string
	written  version.Version
	filled   version.Version
	suffixed bool
}

func readLimits(versions string) ([]limit, bool) {
	var limits []limit
	for text := range strings.SplitSeq(versions, rangeSeparator) {
		match := versionLimit.FindStringSubmatch(text)
		if match == nil {
			return nil, false
		}
		written, readable := version.Parse(match[2])
		filled, fits := version.Parse(padded(match[2]))
		if !readable || !fits {
			return nil, false
		}
		limits = append(limits, limit{operator: match[1], written: written, filled: filled, suffixed: match[3] != ""})
	}
	return limits, true
}

// partsOf joins a lower limit with a higher upper limit directly behind it.
// Every other limit is a part by itself.
func partsOf(limits []limit) [][]limit {
	var parts [][]limit
	for len(limits) > 0 {
		size := 1
		if len(limits) > 1 && limits[0].opens() && limits[1].closes() && limits[0].filled.Compare(limits[1].filled) <= 0 {
			size = 2
		}
		parts, limits = append(parts, limits[:size]), limits[size:]
	}
	return parts
}

func (l limit) opens() bool {
	return strings.HasPrefix(l.operator, ">")
}

func (l limit) closes() bool {
	return strings.HasPrefix(l.operator, "<")
}

// reaches reports unknown for a version that only the suffix of the limit, or
// its own, could put on one side.
func (l limit) reaches(current version.Version) reach {
	order := current.Compare(l.filled)
	if l.suffixed && current.StartsWith(l.written) || order == 0 && current.Prerelease() {
		return unknown
	}
	if slices.Contains(holdsFor[l.operator], order) {
		return inside
	}
	return outside
}

func padded(numbers string) string {
	for strings.Count(numbers, ".")+1 < versionComponents {
		numbers += ".0"
	}
	return numbers
}
