package version

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const (
	fewestComponents = 2
	mostDigits       = 18
	versionPrefix    = 1
	marks            = "vV"
	dot              = "."
	dash             = "-"
)

// leadingZero finds dates such as 22.04 or 2026.05.1, which count months and no releases.
var leadingZero = regexp.MustCompile(`^[vV]?(?:\d+\.)*0\d`)

var onlyNumbers = regexp.MustCompile(`^[vV]?\d+(?:\.\d+)*$`)

var digits = regexp.MustCompile(`\d+`)

var twoNumbersOrMore = regexp.MustCompile(`^\d+(?:\.\d+)+$`)

var pieces = regexp.MustCompile(`[^-+._]+`)

var numbersAdded = regexp.MustCompile(`^([vV]?\d+\.\d+)((?:\.\d+)+)(.*)$`)

const anyNumber = "0"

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
	return InLines([]string{current}, tags)
}

// InLines returns the tags in the line of any of the versions.
func InLines(versions, tags []string) []string {
	wanted := map[line]bool{}
	for _, text := range versions {
		if own, _, found := lineOf(text); found {
			wanted[own] = true
		}
	}
	var found []string
	for _, tag := range tags {
		if own, _, valid := lineOf(tag); valid && wanted[own] {
			found = append(found, tag)
		}
	}
	return found
}

// NewerInLine returns the tags that are a higher release than current in the
// same line, written the same way and with exactly the same suffix, the highest
// first. The line of 1.2.3 is 1.2. The line of 18.6 is 18. Nothing is newer
// than 18.6 if a tag ends in it behind another version, such as 2.0-18.6, which
// shows that it moves, or if a tag is written like it with more numbers, such
// as 18.6.1 or 18.6.2026.09.29. The list cannot say whether 18.6 moves with
// such a tag. Only the content of the two can, and NewerBeside says what is
// newer if it does not. A tag that is written differently is never newer and
// shows nothing. All tags of the image have to be given at once.
func NewerInLine(current string, tags []string) []string {
	own, from, found := lineOf(current)
	if !found || showsMove(current, own, from, tags) {
		return nil
	}
	return highestFirst(above(own, from, tags))
}

// NewerWithOtherSuffixNumbers returns the tags that are newer than current
// and differ from its line only in the numbers of the suffix. There are two
// kinds. One is a higher release, such as 1.2.4-alpine3.23 for
// 1.2.3-alpine3.22, if no tag of the line itself is as high. So the line ended
// there and went on with other numbers. The other is a later build of the
// release of current, such as 1.2.3-r6 for 1.2.3-r5, if no tag of the line is
// higher: the same numbers, and a suffix in which only build revisions differ.
// The words of the suffix and what stands between them have to be the same,
// and Classify has to call the tag an update: no number of the suffix is
// lower, except for a build revision, which may start again. The same release
// with any other number changed, such as 1.2.3-alpine3.23, is not newer, and
// nothing is newer than a pre-release. A tag of two numbers has nothing newer
// where NewerInLine has nothing for it because of another tag, and a tag of
// two numbers that the list shows to move in the same way is not newer: it is
// no release. The highest release comes first, and of one release the suffix with the lowest numbers.
// All tags of the image have to be given at once.
func NewerWithOtherSuffixNumbers(current string, tags []string) []string {
	own, from, found := lineOf(current)
	if !found || from.Prerelease() || showsMove(current, own, from, tags) {
		return nil
	}
	highest, shape := from, own.withAnyNumbers()
	var others []release
	for _, tag := range tags {
		other, parsed, valid := lineOf(tag)
		switch {
		case !valid:
		case other == own:
			if parsed.Compare(highest) > 0 {
				highest = parsed
			}
		case other.withAnyNumbers() == shape && Classify(current, tag) != Unknown:
			others = append(others, release{tag, parsed, other})
		}
	}
	laterBuilds := own.withAnyBuild()
	others = slices.DeleteFunc(others, func(other release) bool {
		order := other.parsed.Compare(highest)
		return order < 0 || order == 0 && (from.Compare(highest) < 0 || other.line.withAnyBuild() != laterBuilds)
	})
	if own.count == fewestComponents && len(others) > 0 {
		moving := movingIn(tags)
		others = slices.DeleteFunc(others, func(other release) bool { return moving.has(other.tag, other.line.suffix) })
	}
	slices.SortFunc(others, func(first, second release) int {
		return cmp.Or(second.parsed.Compare(first.parsed), first.parsed.compareSuffix(second.parsed), strings.Compare(first.tag, second.tag))
	})
	return names(others)
}

// withAnyNumbers is the line without the numbers of its suffix.
func (l line) withAnyNumbers() line {
	l.suffix = digits.ReplaceAllString(l.suffix, anyNumber)
	return l
}

// withAnyBuild is the line without the numbers of the build revisions in its
// suffix, such as that of r5 or k3s1. Every other character stays.
func (l line) withAnyBuild() line {
	l.suffix = pieces.ReplaceAllStringFunc(l.suffix, func(piece string) string {
		if match := revision.FindStringSubmatch(piece); match != nil {
			return match[1] + anyNumber
		}
		return piece
	})
	return l
}

// LongerRelease returns the highest tag that is written like current with
// exactly one number more, such as 3.10.2 for 3.10. If there is none, it is the
// highest that is written like current with two numbers more or more, such as
// 3.12.2026.09.29.02 for 3.12 or 9.8.20260525.0-minimal for 9.8-minimal. The
// list cannot say whether current moves with it; only their content can. Of
// the tags with two numbers more or more, one with a number of more than 18
// digits has no order and comes before all others, and of two that are equally
// high the one that sorts last as text comes first. It is empty if current
// does not have two numbers, if there is no such tag, and if a tag that ends
// in current behind another version shows the move anyway.
func LongerRelease(current string, tags []string) string {
	longer := longerReleases(current, tags)
	if len(longer) == 0 {
		return ""
	}
	return longer[0]
}

// NewerBeside returns what is newer than a current of two numbers that does
// not serve the content of its LongerRelease, the highest first: the higher
// releases of its line, and the tags in the line of its LongerRelease. For a
// LongerRelease with one number more these are all tags with one number more.
// For one with more numbers they are those with as many numbers and the same
// second number, and none if it has no line because of a leading zero, as
// 3.12.2026.09.29.02 has: then no tag with numbers added is newer. Other tags
// with a dot and more behind current show nothing then. It is empty if there
// is no LongerRelease.
func NewerBeside(current string, tags []string) []string {
	longer := longerReleases(current, tags)
	if len(longer) == 0 {
		return nil
	}
	own, from, _ := lineOf(current)
	newer := above(own, from, tags)
	if beside, _, hasLine := lineOf(longer[0]); hasLine {
		newer = append(newer, above(beside, from, longer)...)
	}
	return highestFirst(newer)
}

func longerReleases(current string, tags []string) []string {
	own, from, found := lineOf(current)
	if !found || own.count != fewestComponents || slices.ContainsFunc(tags, func(tag string) bool { return standsBehindVersion(current, own.suffix, tag) }) {
		return nil
	}
	if oneMore := highestFirst(above(own.longer(from), from, tags)); len(oneMore) > 0 {
		return oneMore
	}
	return withNumbersAdded(current, own.suffix, tags)
}

// addition is a tag that adds two numbers or more to a tag of two numbers.
// One with a number of more than 18 digits has no numbers and no order.
type addition struct {
	tag     string
	numbers []int64
	ordered bool
}

func additionOf(tag, added string) addition {
	found := addition{tag: tag, ordered: true}
	for number := range strings.SplitSeq(added, dot) {
		if len(number) > mostDigits {
			return addition{tag: tag}
		}
		found.numbers = append(found.numbers, toNumber(number))
	}
	return found
}

// before orders additions for a comparison of content: first those without an
// order, then the highest numbers, and of equals the one that sorts last as text.
func (a addition) before(other addition) int {
	switch {
	case a.ordered && !other.ordered:
		return 1
	case !a.ordered && other.ordered:
		return -1
	}
	return cmp.Or(slices.Compare(other.numbers, a.numbers), strings.Compare(other.tag, a.tag))
}

// withNumbersAdded returns every tag for which addsNumbers holds, the one to
// compare the content with first.
func withNumbersAdded(current, suffix string, tags []string) []string {
	var found []addition
	for _, tag := range tags {
		if added, adds := addedTo(current, suffix, tag); adds {
			found = append(found, additionOf(tag, added))
		}
	}
	slices.SortFunc(found, addition.before)
	var names []string
	for _, other := range found {
		names = append(names, other.tag)
	}
	return slices.Compact(names)
}

// longer is the line of the versions that add one number to a version of two.
func (l line) longer(current Version) line {
	l.count, l.minor = l.count+1, current.numbers[minorComponent]
	return l
}

type release struct {
	tag    string
	parsed Version
	line   line
}

func above(wanted line, from Version, tags []string) []release {
	var higher []release
	for _, tag := range tags {
		if other, parsed, valid := lineOf(tag); valid && other == wanted && parsed.Compare(from) > 0 {
			higher = append(higher, release{tag, parsed, other})
		}
	}
	return higher
}

func highestFirst(found []release) []string {
	slices.SortStableFunc(found, func(first, second release) int { return second.parsed.Compare(first.parsed) })
	return names(found)
}

func names(found []release) []string {
	var tags []string
	for _, other := range found {
		tags = append(tags, other.tag)
	}
	return slices.Compact(tags)
}

// showsMove reports whether nothing is newer than a current of two numbers by
// the list alone. A tag that ends in current behind another version shows that
// it moves. A tag written like current with exactly one number more leaves it
// to the content of the two, which LongerRelease is for, and so does a tag
// written like current with two numbers more or more. A longer tag that is
// written differently, with another v or suffix, shows nothing.
func showsMove(current string, own line, from Version, tags []string) bool {
	if own.count != fewestComponents {
		return false
	}
	return len(above(own.longer(from), from, tags)) > 0 || slices.ContainsFunc(tags, func(tag string) bool {
		return standsBehindVersion(current, own.suffix, tag) || addsNumbers(current, own.suffix, tag)
	})
}

// addsNumbers reports whether a tag is a current of two numbers with two
// numbers or more behind them, such as 3.12.2026.09.29.02 for 3.12 or
// 9.8.20260525.0-minimal for 9.8-minimal. The v in front, the two numbers and
// the suffix are the same character by character. Such a tag is no release of
// the line of current. Its content is compared with that of current if no tag
// has exactly one number more.
func addsNumbers(current, suffix, tag string) bool {
	_, adds := addedTo(current, suffix, tag)
	return adds
}

// addedTo returns the numbers that a tag adds to current if addsNumbers holds.
func addedTo(current, suffix, tag string) (string, bool) {
	behind, starts := strings.CutPrefix(tag, strings.TrimSuffix(current, suffix)+dot)
	added, ends := strings.CutSuffix(behind, suffix)
	return added, starts && ends && twoNumbersOrMore.MatchString(added)
}

func standsBehindVersion(current, suffix, tag string) bool {
	ending, behind := endingBehindVersion(tag)
	return behind && slices.Contains(endingsOf(current, suffix), ending)
}

// endingBehindVersion returns what stands in a tag behind a version of
// nothing but numbers and a dash, such as 3.12-slim in 2.0.1-3.12-slim.
func endingBehindVersion(tag string) (string, bool) {
	front, ending, found := strings.Cut(tag, dash)
	return ending, found && onlyNumbers.MatchString(front)
}

// endingsOf are the endings behind another version that show a move of
// current: current itself, and current without its suffix, both without the v.
func endingsOf(current, suffix string) []string {
	whole := strings.TrimLeft(current, marks)
	return []string{whole, strings.TrimSuffix(whole, suffix)}
}

// moving is what one reading of a list shows to move. beside has the tags of
// two numbers for which showsMove finds a tag that adds numbers to them.
// behind has every ending that stands behind another version.
type moving struct {
	beside, behind map[string]bool
}

// movingIn reads a list once, so that asking about many of its tags does not
// read it once for each. For every tag that adds numbers to a tag of two it
// asks showsMove about each such shorter tag and this one alone.
func movingIn(tags []string) moving {
	found := moving{map[string]bool{}, map[string]bool{}}
	for _, tag := range tags {
		if ending, behind := endingBehindVersion(tag); behind {
			found.behind[ending] = true
		}
		for _, shorter := range shorterTags(tag) {
			if own, from, valid := lineOf(shorter); valid && showsMove(shorter, own, from, []string{tag}) {
				found.beside[shorter] = true
			}
		}
	}
	return found
}

// shorterTags returns every tag of two numbers that a tag can add numbers to.
// The last of the added numbers can also start the suffix, as .5x does in
// 3.13.1.5x, so each of them is tried as the start of it.
func shorterTags(tag string) []string {
	match := numbersAdded.FindStringSubmatch(tag)
	if match == nil {
		return nil
	}
	var shorter []string
	for cut := len(match[2]); cut > 0; cut = strings.LastIndex(match[2][:cut], dot) {
		shorter = append(shorter, match[1]+match[2][cut:]+match[3])
	}
	return shorter
}

// has reports what showsMove reports for a tag of two numbers and the list.
func (m moving) has(current, suffix string) bool {
	return m.beside[current] || slices.ContainsFunc(endingsOf(current, suffix), func(ending string) bool { return m.behind[ending] })
}

// TwoNumbers reports whether a version has a line and two numbers, such as 18.6.
func TwoNumbers(text string) bool {
	own, _, found := lineOf(text)
	return found && own.count == fewestComponents
}
