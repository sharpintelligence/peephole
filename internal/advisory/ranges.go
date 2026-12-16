package advisory

import (
	"regexp"
	"strings"

	"github.com/sharpintelligence/peephole/internal/version"
)

var (
	rangeTerm      = regexp.MustCompile(`^(>=|<=|==|=|>|<)?([vV]?\d(?:\S*[0-9A-Za-z])?)$`)
	operatorSpaces = regexp.MustCompile(`(>=|<=|==|=|>|<)\s+`)
)

type bound struct {
	operator string
	version  version.Version
}

// affects reads the version range of an advisory, which its author may have
// written in any form. It reports known only if the answer is certain.
func affects(text string, candidate version.Version) (affected, known bool) {
	for _, alternative := range strings.Split(strings.ReplaceAll(text, "&&", ","), "||") {
		matches, understood := matchesAll(alternative, candidate)
		if !understood {
			return false, false
		}
		affected = affected || matches
	}
	return affected, true
}

func matchesAll(text string, candidate version.Version) (matches, known bool) {
	bounds, understood := readBounds(text)
	if !understood {
		return false, false
	}
	matches = true
	for _, limit := range bounds {
		satisfied, comparable := limit.allows(candidate)
		if !comparable {
			return false, false
		}
		matches = matches && satisfied
	}
	return matches, true
}

func readBounds(text string) ([]bound, bool) {
	terms := strings.FieldsFunc(operatorSpaces.ReplaceAllString(text, "$1"), func(character rune) bool { return character == ',' || character == ' ' })
	var lower, upper, exact []bound
	for _, term := range terms {
		match := rangeTerm.FindStringSubmatch(term)
		if match == nil {
			return nil, false
		}
		parsed, valid := version.Parse(match[2])
		if !valid {
			return nil, false
		}
		limit := bound{operator: match[1], version: parsed}
		switch limit.operator {
		case ">", ">=":
			lower = append(lower, limit)
		case "<", "<=":
			upper = append(upper, limit)
		default:
			exact = append(exact, limit)
		}
	}
	ambiguous := len(lower) > 1 || len(upper) > 1 || len(exact) > 1 || len(exact) == 1 && len(terms) > 1
	if len(terms) == 0 || ambiguous {
		return nil, false
	}
	if len(lower) == 1 && len(upper) == 1 && lower[0].version.Compare(upper[0].version) > 0 {
		return nil, false
	}
	return append(append(lower, upper...), exact...), true
}

func (b bound) allows(candidate version.Version) (allowed, known bool) {
	order := candidate.Compare(b.version)
	if order == 0 && !candidate.SameSuffix(b.version) {
		return false, false
	}
	switch b.operator {
	case ">":
		return order > 0, true
	case ">=":
		return order >= 0, true
	case "<":
		return order < 0, true
	case "<=":
		return order <= 0, true
	default:
		return order == 0, true
	}
}
