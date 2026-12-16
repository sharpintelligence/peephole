package change

import (
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	digestAlgorithm = "sha256:"
	decimalDigits   = "0123456789"
)

var announcedVersion = regexp.MustCompile(`(?:\bto|→|➔|➜)\s+(v?\d[\w.+-]*|[0-9a-f]{7,64})\b`)

// VersionsAgree reports whether the version a title announces is one the
// change moves to. Titles that announce no version agree with everything. A
// title can only be a reason to refuse.
func VersionsAgree(title string, updates []facts.Update) bool {
	match := announcedVersion.FindStringSubmatch(strings.ToLower(title))
	if match == nil {
		return true
	}
	announced := strings.TrimPrefix(match[1], "v")
	return slices.ContainsFunc(updates, func(update facts.Update) bool {
		rest, sameVersion := strings.CutPrefix(strings.TrimPrefix(strings.ToLower(update.NewVersion), "v"), announced)
		sameVersion = sameVersion && (rest == "" || !strings.ContainsAny(rest[:1], decimalDigits))
		return sameVersion || strings.HasPrefix(strings.TrimPrefix(update.NewDigest, digestAlgorithm), announced)
	})
}
