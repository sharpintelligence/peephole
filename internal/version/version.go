// Package version compares the version numbers found in dependency pins.
package version

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Kind says how far apart two versions are.
type Kind string

// Kinds of update. Added is a package that was not there before. Unknown
// covers downgrades, changed flavours and anything that cannot be compared.
const (
	Digest  Kind = "digest"
	Added   Kind = "added"
	Patch   Kind = "patch"
	Minor   Kind = "minor"
	Major   Kind = "major"
	Unknown Kind = "unknown"
)

const (
	rangeOperators  = "^~>=<! "
	componentLimit  = 4
	majorComponent  = 0
	minorComponent  = 1
	firstStableMajo = 1
)

var (
	pattern    = regexp.MustCompile(`^[vV]?(\d{1,18}(?:\.\d{1,18}){0,3})([-+._]?[0-9A-Za-z][0-9A-Za-z.+_-]*)?$`)
	digits     = regexp.MustCompile(`\d+`)
	prerelease = regexp.MustCompile(`(?i)^[-._]?(?:(?:a|b|c|rc|alpha|beta|dev|pre|preview|canary|next|nightly|snapshot)[-.]?\d*(?:[-.+]|$)|0\.\d|\d{14}-)`)
)

// Version is a parsed version number.
type Version struct {
	numbers [componentLimit]int64
	suffix  string
}

// Worse returns the kind that deserves more caution.
func Worse(first, second Kind) Kind {
	order := []Kind{Digest, Added, Patch, Minor, Major, Unknown}
	if slices.Index(order, second) > slices.Index(order, first) {
		return second
	}
	return first
}

// Parse reads a version, ignoring range operators in front of it.
func Parse(text string) (Version, bool) {
	match := pattern.FindStringSubmatch(Trim(text))
	if match == nil {
		return Version{}, false
	}
	parsed := Version{suffix: match[2]}
	for index, component := range strings.Split(match[1], ".") {
		number, err := strconv.ParseInt(component, 10, 64)
		if err != nil {
			return Version{}, false
		}
		parsed.numbers[index] = number
	}
	return parsed, true
}

// Trim removes the range operators and spaces in front of a version.
func Trim(text string) string {
	return strings.TrimSpace(strings.TrimLeft(text, rangeOperators))
}

// Prerelease reports whether the version is marked as not final.
func (v Version) Prerelease() bool {
	return prerelease.MatchString(v.suffix)
}

// SameSuffix reports whether what follows the numbers is equal in both versions.
func (v Version) SameSuffix(other Version) bool {
	return v.suffix == other.suffix
}

// Compare orders versions by their numbers and ignores the suffix.
func (v Version) Compare(other Version) int {
	for index, number := range v.numbers {
		if order := cmp.Compare(number, other.numbers[index]); order != 0 {
			return order
		}
	}
	return 0
}

// SameMinor reports whether both versions share their first two numbers.
func (v Version) SameMinor(other Version) bool {
	return v.numbers[majorComponent] == other.numbers[majorComponent] && v.numbers[minorComponent] == other.numbers[minorComponent]
}

// SameFlavour reports whether both suffixes are equal apart from their digits.
func (v Version) SameFlavour(other Version) bool {
	return digits.ReplaceAllString(v.suffix, "") == digits.ReplaceAllString(other.suffix, "")
}

// Classify says what kind of update leads from one version to the next. While
// the major version is 0 a new minor version may break anything, so it counts
// as major.
func Classify(from, to string) Kind {
	if from == to {
		return Digest
	}
	before, beforeValid := Parse(from)
	after, afterValid := Parse(to)
	if !beforeValid || !afterValid {
		return Unknown
	}
	becameFinal := after.suffix == "" && before.Prerelease()
	if !becameFinal && !after.SameFlavour(before) {
		return Unknown
	}
	order := after.Compare(before)
	switch {
	case order < 0:
		return Unknown
	case order == 0 && after.suffix == before.suffix:
		return Digest
	case order == 0:
		return Minor
	case after.numbers[majorComponent] != before.numbers[majorComponent]:
		return Major
	case after.numbers[minorComponent] != before.numbers[minorComponent]:
		if after.numbers[majorComponent] < firstStableMajo {
			return Major
		}
		return Minor
	default:
		return Patch
	}
}
