// Package version orders the version numbers found in dependency pins. What
// it cannot prove to be newer is never called an update.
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

// Kinds of update. Digest is new content under the same version. Unknown is
// everything that is not provably newer.
const (
	Digest  Kind = "digest"
	Patch   Kind = "patch"
	Minor   Kind = "minor"
	Major   Kind = "major"
	Unknown Kind = "unknown"
)

const (
	majorComponent   = 0
	minorComponent   = 1
	firstStableMajor = 1
	shortHashLength  = 7
	describePrefix   = "g"
)

var (
	pattern    = regexp.MustCompile(`^[vV]?(\d{1,18}(?:\.\d{1,18}){0,3})((?:[-+._].*)?)$`)
	separators = regexp.MustCompile(`[-+._]`)
	segment    = regexp.MustCompile(`^([A-Za-z]*)(\d{0,18})$`)
	revision   = regexp.MustCompile(`^(k3s|rke2r|r)(\d{1,18})$`)
	hash       = regexp.MustCompile(`^[0-9a-f]+$`)
	prerelease = regexp.MustCompile(`(?i)^(?:a|b|c|rc|alpha|beta|dev|pre|preview|canary|next|nightly|snapshot|ea|test)$`)
)

// Version is a parsed version number. The zero value has no order.
type Version struct {
	numbers []int64
	suffix  string
	parts   []part
	ordered bool
}

// part is one piece of a suffix, such as rc.1 or alpine3 or r5.
type part struct {
	word     string
	number   int64
	numbered bool
	revision bool
}

// Parse reads a version.
func Parse(text string) (Version, bool) {
	match := pattern.FindStringSubmatch(text)
	if match == nil {
		return Version{}, false
	}
	parsed := Version{suffix: match[2]}
	for component := range strings.SplitSeq(match[1], ".") {
		parsed.numbers = append(parsed.numbers, toNumber(component))
	}
	parsed.parts, parsed.ordered = parseSuffix(match[2])
	return parsed, true
}

// parseSuffix splits a suffix into words and numbers. It reports false when
// a piece is a commit hash or has no order.
func parseSuffix(suffix string) (parts []part, ordered bool) {
	if suffix == "" {
		return nil, true
	}
	for piece := range strings.SplitSeq(separators.ReplaceAllString(suffix[1:], "."), ".") {
		if match := revision.FindStringSubmatch(piece); match != nil {
			parts = append(parts, part{word: match[1], number: toNumber(match[2]), numbered: true, revision: true})
			continue
		}
		match := segment.FindStringSubmatch(piece)
		if match == nil || looksLikeHash(piece) {
			return nil, false
		}
		parts = append(parts, part{word: match[1], number: toNumber(match[2]), numbered: match[2] != ""})
	}
	return parts, true
}

// toNumber reads digits. The patterns admit at most 18 of them, which always fit; none count as zero.
func toNumber(digits string) int64 {
	number, _ := strconv.ParseInt(digits, 10, 64)
	return number
}

func looksLikeHash(piece string) bool {
	piece = strings.TrimPrefix(piece, describePrefix)
	hasLetter, hasDigit := strings.ContainsAny(piece, "abcdef"), strings.ContainsAny(piece, "0123456789")
	return hash.MatchString(piece) && hasDigit && (len(piece) == shortHashLength || len(piece) > shortHashLength && hasLetter)
}

// Prerelease reports whether the version is marked as not final.
func (v Version) Prerelease() bool {
	return slices.ContainsFunc(v.parts, func(piece part) bool { return prerelease.MatchString(piece.word) })
}

// Compare orders versions by their numbers and ignores the suffix.
func (v Version) Compare(other Version) int {
	return slices.Compare(v.numbers, other.numbers)
}

// StartsWith reports whether the first numbers of the version are those of the
// other one, as 9.1.4 starts with 9.1.
func (v Version) StartsWith(other Version) bool {
	return len(v.numbers) >= len(other.numbers) && slices.Equal(v.numbers[:len(other.numbers)], other.numbers)
}

// compareSuffix orders versions by the numbers of their suffixes.
func (v Version) compareSuffix(other Version) int {
	return slices.CompareFunc(v.parts, other.parts, func(first, second part) int { return cmp.Compare(first.number, second.number) })
}

// SameMinor reports whether both versions share their first two numbers.
func (v Version) SameMinor(other Version) bool {
	const shared = minorComponent + 1
	return len(v.numbers) >= shared && len(other.numbers) >= shared && slices.Equal(v.numbers[:shared], other.numbers[:shared])
}

// SameFlavour reports whether both suffixes consist of the same words.
func (v Version) SameFlavour(other Version) bool {
	return slices.EqualFunc(v.parts, other.parts, func(first, second part) bool {
		return first.word == second.word && first.numbered == second.numbered
	})
}

// Classify says what kind of update leads from one version to the next. While
// the major version is 0 a new minor version may break anything, so it counts
// as major.
func Classify(from, to string) Kind {
	if from == to {
		return Digest
	}
	before, _ := Parse(from)
	after, _ := Parse(to)
	if strings.Contains(before.suffix+after.suffix, "+") || !before.ordered || !after.ordered {
		return Unknown
	}
	common := min(len(before.numbers), len(after.numbers))
	for index := range common {
		switch order := cmp.Compare(after.numbers[index], before.numbers[index]); {
		case order < 0:
			return Unknown
		case order > 0:
			return newNumber(before, after, index)
		}
	}
	if len(before.numbers) != len(after.numbers) {
		return Unknown
	}
	return newSuffix(before, after)
}

// newNumber handles a higher version number. Its flavour must not get older.
// Only a build revision and the number of a pre-release may start again. If
// another number of the flavour rises too, such as that of the base in
// 1.2.3-alpine3.22 to 1.2.4-alpine3.23, the update is at least a minor one,
// as it is when only that number rises.
func newNumber(before, after Version, component int) Kind {
	becameFinal := before.Prerelease() && after.suffix == ""
	flavourRises := false
	if !becameFinal {
		if !before.SameFlavour(after) {
			return Unknown
		}
		for index, piece := range after.parts {
			restarts := piece.revision || prerelease.MatchString(piece.word) || piece.word == "" && index > 0 && prerelease.MatchString(after.parts[index-1].word)
			switch order := cmp.Compare(piece.number, before.parts[index].number); {
			case restarts:
			case order < 0:
				return Unknown
			case order > 0:
				flavourRises = true
			}
		}
	}
	switch {
	case component == majorComponent:
		return Major
	case component == minorComponent && after.numbers[majorComponent] < firstStableMajor:
		return Major
	case component == minorComponent || flavourRises:
		return Minor
	default:
		return Patch
	}
}

// newSuffix handles versions with equal numbers: a pre-release that became
// final, or a suffix whose first different number is higher and in which
// nothing after it but a build revision is lower.
func newSuffix(before, after Version) Kind {
	if before.Prerelease() && after.suffix == "" {
		return Minor
	}
	if !before.SameFlavour(after) {
		return Unknown
	}
	kind := Unknown
	for index, piece := range after.parts {
		switch order := cmp.Compare(piece.number, before.parts[index].number); {
		case order > 0:
			kind = Minor
		case order < 0 && (kind == Unknown || !piece.revision):
			return Unknown
		}
	}
	return kind
}
