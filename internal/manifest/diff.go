package manifest

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	hiddenValue     = "(removed)"
	maxLines        = 40
	maxValueLength  = 160
	maxTextLines    = 10
	envField        = "env"
	valueField      = "value"
	minimumEnvDepth = 3
)

var (
	secretFields  = []string{"data", "stringData"}
	sensitiveName = regexp.MustCompile(`(?i)(passw(or)?d|passphrase|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|credentials?|auth|dsn)s?\]?$`)
	sensitiveLine = regexp.MustCompile(`(?i)(passw(or)?d|passphrase|secret|token|key|credentials?|auth\w*|dsn)["']?\s*[:=]|PRIVATE KEY|^[A-Za-z0-9+/=]{40,}$`)
	addressLogin  = regexp.MustCompile(`://[^/@\s]+@`)
)

type diffWriter struct {
	limit     int
	text      strings.Builder
	quiet     int
	truncated bool
}

func (w *diffWriter) add(candidate pair) {
	before, after := candidate.contents()
	mark := "~"
	switch {
	case candidate.before == nil:
		mark = "+"
	case candidate.after == nil:
		mark = "-"
	}
	quietBefore, quietAfter := withoutNoise(before), withoutNoise(after)
	if sameValue(quietBefore, quietAfter) {
		w.quiet++
		return
	}
	lines := []string{fmt.Sprintf("%s %s", mark, shortened(candidate.identity().String()))}
	switch {
	case candidate.before != nil && candidate.after != nil && isDefinition(candidate.identity()):
		changes := definitionChanges(candidate)
		if len(changes) == 0 {
			changes = []string{"only descriptions, labels or annotations changed"}
		}
		for _, change := range changes {
			lines = append(lines, "    "+shortened(change))
		}
	case candidate.after != nil && !isDefinition(candidate.identity()):
		for _, change := range differences(quietBefore, quietAfter) {
			lines = append(lines, describeDifference(candidate, change)...)
		}
	}
	if len(lines) > maxLines {
		lines = append(lines[:maxLines], fmt.Sprintf("    %d more lines", len(lines)-maxLines))
		w.truncated = true
	}
	w.write(strings.Join(lines, "\n") + "\n")
}

func (w *diffWriter) write(entry string) {
	if w.text.Len()+len(entry) > w.limit {
		w.truncated = true
		return
	}
	w.text.WriteString(entry)
}

func (w *diffWriter) finish() (text string, truncated bool) {
	if w.quiet > 0 {
		w.write(fmt.Sprintf("%d resources changed only in version labels or checksums\n", w.quiet))
	}
	return w.text.String(), w.truncated
}

func describeDifference(candidate pair, change difference) []string {
	path := "    " + shortened(change.String())
	if hidden(candidate.identity(), change.path) {
		return []string{path + ": " + hiddenValue}
	}
	before, beforeText := change.before.(string)
	after, afterText := change.after.(string)
	if beforeText && afterText && (strings.Contains(before, "\n") || strings.Contains(after, "\n")) {
		return append([]string{path + ":"}, changedLines(before, after)...)
	}
	switch {
	case change.before == nil:
		return []string{path + ": " + shown(change.after)}
	case change.after == nil:
		return []string{path + ": " + shown(change.before) + " -> gone"}
	default:
		return []string{path + ": " + shown(change.before) + " -> " + shown(change.after)}
	}
}

func hidden(kind identity, path []string) bool {
	if kind.kind == secretKind {
		isAnnotation := len(path) > 1 && path[0] == metadataField && path[1] == "annotations"
		return slices.Contains(secretFields, path[0]) || isAnnotation
	}
	last := path[len(path)-1]
	if last == valueField && len(path) >= minimumEnvDepth && path[len(path)-minimumEnvDepth] == envField {
		last = path[len(path)-minimumEnvDepth+1]
	}
	return sensitiveName.MatchString(last)
}

func changedLines(before, after string) []string {
	previous, current := strings.Split(before, "\n"), strings.Split(after, "\n")
	lines := append(missingFrom(previous, current, "-"), missingFrom(current, previous, "+")...)
	if len(lines) > maxTextLines {
		lines = append(lines[:maxTextLines], fmt.Sprintf("      %d more changed lines", len(lines)-maxTextLines))
	}
	return lines
}

func missingFrom(lines, others []string, mark string) []string {
	known := make(map[string]bool, len(others))
	for _, line := range others {
		known[line] = true
	}
	var missing []string
	for _, line := range lines {
		if !known[line] {
			missing = append(missing, "      "+mark+" "+shown(line))
		}
	}
	return missing
}

func shown(value any) string {
	switch typed := value.(type) {
	case object:
		return fmt.Sprintf("(%d fields)", len(typed))
	case []any:
		return fmt.Sprintf("(%d items)", len(typed))
	case string:
		if slices.ContainsFunc(strings.Split(typed, "\n"), sensitiveLine.MatchString) {
			return hiddenValue
		}
		return shortened(strconv.Quote(addressLogin.ReplaceAllString(typed, "://"+hiddenValue+"@")))
	default:
		return fmt.Sprint(value)
	}
}

func shortened(text string) string {
	return safetext.Line(text, maxValueLength)
}
