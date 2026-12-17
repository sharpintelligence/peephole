package manifest

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	hiddenValue     = "(not shown)"
	maxLines        = 40
	maxValueLength  = 160
	valueField      = "value"
	minSecretLength = 16
)

var (
	plainValue     = regexp.MustCompile(`^[A-Za-z0-9 ._:/*-]{0,80}$`)
	unbroken       = regexp.MustCompile(`[A-Za-z0-9+/=_]+`)
	contentAddress = regexp.MustCompile(`^(sha256:)?([0-9a-f]{40}|[0-9a-f]{64})$`)
	sensitiveLine  = regexp.MustCompile(`(?i)(pass\w*|secret|token|key|credentials?|auth\w*|dsn)["']?\s*[:=]|PRIVATE KEY`)
	addressLogin   = regexp.MustCompile(`://[^/@\s]+@`)

	privatePositions = []string{
		envFieldName, "args", "command", "data", "stringData", "binaryData", "annotations", "httpHeaders", "parameters", "volumeAttributes", "options", "attributes",
	}
	knownFields = []string{
		"imagePullPolicy", "type", "cpu", "memory", "storage", "storageClassName", "accessModes", "clusterIP", "serviceName", "serviceAccountName",
		"kind", "apiGroup", "apiGroups", "verbs", "resources", "nonResourceURLs", "port", "targetPort", "scheme", "protocol", "restartPolicy", "provisioner", "reclaimPolicy", "volumeBindingMode",
	}
	knownCustomFields = []string{
		"tag", "version", "targetRevision", "revision", "semver", "digest", "commit", "chart", "replicas", "instances", "size", "storageClass",
	}
)

const envFieldName = "env"

type diffWriter struct {
	limit     int
	generated int
	text      strings.Builder
	quiet     int
	truncated bool
}

func (w *diffWriter) add(candidate pair) {
	mark := "~"
	switch {
	case candidate.before == nil:
		mark = "+"
	case candidate.after == nil:
		mark = "-"
	}
	before, after := candidate.quiet()
	if mark == "~" && sameValue(before, after) {
		w.quiet++
		return
	}
	lines := []string{mark + " " + shortened(candidate.identity().String())}
	switch {
	case mark == "~" && isDefinition(candidate.identity()):
		for _, change := range definitionChanges(candidate) {
			lines = append(lines, "    "+shortened(change))
		}
	case mark != "-" && !isDefinition(candidate.identity()):
		for _, change := range differences(before, after) {
			lines = append(lines, "    "+describeDifference(candidate.identity(), change))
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
		w.write(fmt.Sprintf("%d resources changed only in version labels, checksums, descriptions or generated values\n", w.quiet))
	}
	if w.generated > 0 {
		w.write(fmt.Sprintf("%d values are generated anew by every rendering\n", w.generated))
	}
	return w.text.String(), w.truncated
}

func describeDifference(kind identity, change difference) string {
	path := shortened(change.String()) + ": "
	switch {
	case change.before == nil:
		return path + shown(kind, change.path, change.after)
	case change.after == nil:
		return path + shown(kind, change.path, change.before) + " -> gone"
	default:
		return path + shown(kind, change.path, change.before) + " -> " + shown(kind, change.path, change.after)
	}
}

func shown(kind identity, path []string, value any) string {
	field := path[len(path)-1]
	if isItem(field) && len(path) > 1 {
		field = path[len(path)-2]
	}
	isPrivate := slices.ContainsFunc(path, func(segment string) bool { return slices.Contains(privatePositions, segment) })
	isKnown := slices.Contains(knownFields, field) && !isCustom(kind) || slices.Contains(knownCustomFields, field) && isCustom(kind)
	written, isString := value.(string)
	switch {
	case kind.kind == secretKind || isPrivate:
		return hiddenValue
	case slices.Contains(imageFields, field) && isString:
		return shownImage(written)
	case isString && isKnown && plainValue.MatchString(written) && (!looksSecret(written) || contentAddress.MatchString(written)):
		return shortened(written)
	case !isString && (isKnown || !isCustom(kind)):
		return shownScalar(value)
	default:
		return hiddenValue
	}
}

func shownScalar(value any) string {
	switch typed := value.(type) {
	case object:
		return fmt.Sprintf("(%d fields)", len(typed))
	case []any:
		return fmt.Sprintf("(%d items)", len(typed))
	default:
		return fmt.Sprint(value)
	}
}

func shownImage(image string) string {
	if !imageName.MatchString(image) || looksSecret(imageTag(image)) {
		return hiddenValue
	}
	return shortened(image)
}

func looksSecret(value string) bool {
	return slices.ContainsFunc(unbroken.FindAllString(value, -1), func(part string) bool {
		return len(part) >= minSecretLength && strings.ContainsFunc(part, unicode.IsDigit) && strings.ContainsFunc(part, unicode.IsLetter)
	})
}

func shortened(text string) string {
	return safetext.Line(text, maxValueLength)
}
