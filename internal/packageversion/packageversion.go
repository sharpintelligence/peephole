// Package packageversion orders the versions of packages the way the
// distribution that publishes them does.
package packageversion

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// Kinds of package whose order is known, as scanners name them.
const (
	Debian = "deb"
	Alpine = "apk"
)

// Compare returns -1, 0 or 1 if the first version is lower than the second,
// equal to it or higher. It is not known if the kind of package has no order
// here, or if its package manager would not accept one of the versions.
func Compare(kind, first, second string) (order int, known bool) {
	switch kind {
	case Debian:
		return compareDebian(first, second)
	case Alpine:
		return compareAlpine(first, second)
	default:
		return 0, false
	}
}

const (
	digits       = "0123456789"
	tilde        = '~'
	afterTilde   = 0
	afterLetters = 256
)

// debianVersion has the parts epoch, upstream version and revision.
var debianVersion = regexp.MustCompile(`^(?:([0-9]+):)?([0-9][A-Za-z0-9.+~:-]*?)(?:-([A-Za-z0-9.+~]+))?$`)

func compareDebian(first, second string) (order int, known bool) {
	before, after := debianVersion.FindStringSubmatch(first), debianVersion.FindStringSubmatch(second)
	if before == nil || after == nil || strings.HasSuffix(before[2], "-") || strings.HasSuffix(after[2], "-") {
		return 0, false
	}
	for part := 1; part < len(before); part++ {
		if order := compareDebianPart(before[part], after[part]); order != 0 {
			return order, true
		}
	}
	return 0, true
}

// compareDebianPart compares in turn what is not a digit, character by
// character, and the number that follows it.
func compareDebianPart(first, second string) int {
	for first != "" || second != "" {
		var firstText, secondText, firstNumber, secondNumber string
		firstText, first = cutBefore(first, true)
		secondText, second = cutBefore(second, true)
		for index := range max(len(firstText), len(secondText)) {
			if order := cmp.Compare(debianWeight(firstText, index), debianWeight(secondText, index)); order != 0 {
				return order
			}
		}
		firstNumber, first = cutBefore(first, false)
		secondNumber, second = cutBefore(second, false)
		if order := compareNumbers(firstNumber, secondNumber); order != 0 {
			return order
		}
	}
	return 0
}

// cutBefore splits a text before its first digit, or before the first character that is none.
func cutBefore(text string, digit bool) (start, rest string) {
	end := strings.IndexFunc(text, func(character rune) bool { return strings.ContainsRune(digits, character) == digit })
	if end < 0 {
		return text, ""
	}
	return text[:end], text[end:]
}

// debianWeight sorts a tilde before the end of a text, and letters before
// everything else.
func debianWeight(text string, index int) int {
	if index >= len(text) {
		return afterTilde
	}
	switch character := text[index]; {
	case character == tilde:
		return afterTilde - 1
	case character >= 'A' && character <= 'Z', character >= 'a' && character <= 'z':
		return int(character)
	default:
		return int(character) + afterLetters
	}
}

func compareNumbers(first, second string) int {
	first, second = strings.TrimLeft(first, "0"), strings.TrimLeft(second, "0")
	return cmp.Or(cmp.Compare(len(first), len(second)), strings.Compare(first, second))
}

type alpineToken struct {
	kind alpineKind
	text string
}

type alpineKind int

// The order matters: of two versions that are equal up to a point, the one
// whose next token comes first here is higher.
const (
	firstNumber alpineKind = iota
	nextNumber
	letter
	suffix
	suffixNumber
	revision
	end
)

var (
	alpineVersion = regexp.MustCompile(`^([0-9]+)((?:\.[0-9]+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*)(?:-r([0-9]+))?$`)
	alpineSuffix  = regexp.MustCompile(`_([a-z]+)([0-9]*)`)

	prereleases  = []string{"alpha", "beta", "pre", "rc"}
	suffixesRise = slices.Concat(prereleases, []string{"cvs", "svn", "git", "hg", "p"})
)

// compareAlpine does not know versions with a commit hash, which have no order.
func compareAlpine(first, second string) (order int, known bool) {
	before, after := alpineTokens(first), alpineTokens(second)
	if before == nil || after == nil {
		return 0, false
	}
	for index := range min(len(before), len(after)) {
		mine, other := before[index], after[index]
		if mine.kind != other.kind {
			switch {
			case mine.isPrerelease():
				return -1, true
			case other.isPrerelease():
				return 1, true
			default:
				return cmp.Compare(other.kind, mine.kind), true
			}
		}
		if order := mine.compare(other); order != 0 {
			return order, true
		}
	}
	return 0, true
}

func alpineTokens(version string) []alpineToken {
	parts := alpineVersion.FindStringSubmatch(version)
	if parts == nil {
		return nil
	}
	tokens := []alpineToken{{firstNumber, parts[1]}}
	for number := range strings.SplitSeq(strings.TrimPrefix(parts[2], "."), ".") {
		tokens = append(tokens, alpineToken{nextNumber, number})
	}
	tokens = append(tokens, alpineToken{letter, parts[3]})
	for _, found := range alpineSuffix.FindAllStringSubmatch(parts[4], -1) {
		tokens = append(tokens, alpineToken{suffix, found[1]}, alpineToken{suffixNumber, found[2]})
	}
	tokens = append(tokens, alpineToken{revision, parts[5]})
	return append(slices.DeleteFunc(tokens, func(token alpineToken) bool { return token.text == "" }), alpineToken{kind: end})
}

func (t alpineToken) isPrerelease() bool {
	return t.kind == suffix && slices.Contains(prereleases, t.text)
}

// compare treats a number after a point that starts with a zero as a decimal
// fraction, so 1.01 is lower than 1.1.
func (t alpineToken) compare(other alpineToken) int {
	switch {
	case t.kind == suffix:
		return cmp.Compare(slices.Index(suffixesRise, t.text), slices.Index(suffixesRise, other.text))
	case t.kind == letter, t.kind == nextNumber && (t.text[0] == '0' || other.text[0] == '0'):
		return strings.Compare(t.text, other.text)
	default:
		return compareNumbers(t.text, other.text)
	}
}
