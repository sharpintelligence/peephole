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

func readDockerfile(before, after []byte) (pins []pin, problem string) {
	if !sameLineCount(before, after) {
		return nil, ""
	}
	fresh := strings.Split(string(after), lineBreak)
	for index, text := range strings.Split(string(before), lineBreak) {
		old, next := fromLine.FindStringSubmatch(text), fromLine.FindStringSubmatch(fresh[index])
		if text == fresh[index] || old == nil || next == nil {
			continue
		}
		oldName, from, oldOK := parseImage(old[2])
		newName, to, newOK := parseImage(next[2])
		if oldOK && newOK && oldName == newName {
			pins = append(pins, pin{
				datasource: facts.Container, name: newName, before: from, after: to,
				edits: []edit{{line: index, column: utf8.RuneCountInString(old[1]), before: old[2], after: next[2]}},
			})
		}
	}
	return pins, ""
}
