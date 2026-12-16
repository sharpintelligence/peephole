package version

import (
	"regexp"
	"strings"
)

const (
	alternative = "||"
	anything    = "*"
)

var (
	operatorGap = regexp.MustCompile(`([\^~>=<])\s+`)
	wildcard    = regexp.MustCompile(`(\d)(?:\.[xX*])+`)
	comparator  = regexp.MustCompile(`^(\^|~=|~|>=|<=|==|=|>|<)?\s*([vV]?\d[0-9A-Za-z.+_-]*)$`)
)

// Satisfies reports whether a version fits a constraint as written in a
// manifest. A version without an operator must match in every number it
// gives, or, when bareIsCaret is set, be compatible as in Cargo. Constraints
// it does not understand are never satisfied.
func Satisfies(constraint, candidate string, bareIsCaret bool) bool {
	if first, rest, found := strings.Cut(constraint, alternative); found {
		return Satisfies(first, candidate, bareIsCaret) || Satisfies(rest, candidate, bareIsCaret)
	}
	actual, valid := Parse(candidate)
	if !valid {
		return false
	}
	if strings.TrimSpace(constraint) == anything {
		return true
	}
	constraint = wildcard.ReplaceAllString(operatorGap.ReplaceAllString(constraint, "$1"), "$1")
	parts := strings.FieldsFunc(constraint, func(character rune) bool { return character == ',' || character == ' ' })
	for _, part := range parts {
		match := comparator.FindStringSubmatch(strings.TrimSpace(part))
		if match == nil {
			return false
		}
		wanted, valid := Parse(match[2])
		if !valid || !actual.fits(match[1], wanted, strings.Count(match[2], ".")+1, bareIsCaret) {
			return false
		}
	}
	return len(parts) > 0
}

func (v Version) fits(operator string, wanted Version, given int, bareIsCaret bool) bool {
	order := v.Compare(wanted)
	if operator == "" && bareIsCaret {
		operator = "^"
	}
	switch operator {
	case "^":
		return order >= 0 && v.sharesLeading(wanted, wanted.firstNonZero(given)+1)
	case "~":
		return order >= 0 && v.sharesLeading(wanted, min(given, minorComponent+1))
	case "~=":
		return order >= 0 && v.sharesLeading(wanted, given-1)
	case ">=":
		return order >= 0
	case "<=":
		return order <= 0
	case ">":
		return order > 0
	case "<":
		return order < 0
	default:
		return v.sharesLeading(wanted, given) && (given < componentLimit-1 || v.suffix == wanted.suffix)
	}
}

func (v Version) sharesLeading(other Version, count int) bool {
	for index := range min(count, componentLimit) {
		if v.numbers[index] != other.numbers[index] {
			return false
		}
	}
	return true
}

func (v Version) firstNonZero(given int) int {
	for index, number := range v.numbers[:min(given, componentLimit)] {
		if number != 0 {
			return index
		}
	}
	return min(given, componentLimit) - 1
}
