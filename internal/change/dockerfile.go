package change

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// fromLine matches a stage that names its base image literally. Everything
// but the image stays as it is, so the line keeps its meaning even inside a
// here-document.
var fromLine = regexp.MustCompile(`^(FROM (?:--platform=\S+ )?)(\S+)((?: AS [A-Za-z0-9_.-]+)?)$`)

func readDockerfile(before, after []byte) (pins []pin, problems []string) {
	old, next := strings.Split(string(before), lineBreak), strings.Split(string(after), lineBreak)
	for index := range min(len(old), len(next)) {
		from, to := fromLine.FindStringSubmatch(old[index]), fromLine.FindStringSubmatch(next[index])
		if old[index] == next[index] || from == nil || to == nil {
			continue
		}
		if name, oldPin, newPin, ok := movedImage(from[2], to[2]); ok {
			pins = append(pins, pin{
				datasource: facts.Container, name: name, before: oldPin, after: newPin,
				edits: []edit{{line: index, column: utf8.RuneCountInString(from[1]), before: from[2], after: to[2]}},
			})
		}
	}
	return pins, nil
}
