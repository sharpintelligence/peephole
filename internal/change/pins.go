package change

import (
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	chartLock         = "Chart.lock"
	ociScheme         = "oci://"
	annotationReach   = 2
	tokenMark         = "\x00"
	maxNameLength     = 120
	imageName         = `[A-Za-z0-9][A-Za-z0-9.-]*(?::\d+)?(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)+|[a-z0-9]+(?:[._-]+[a-z0-9]+)*`
	imageTag          = `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`
	imageDigest       = `sha256:[0-9a-f]{64}`
	digestAlgorithm   = "sha256:"
	commitHashLength  = 40
	contentHashLength = 64
	githubHost        = "github.com/"
)

var (
	actionLine    = regexp.MustCompile(`^(\s*(?:-\s*)?uses:\s*["']?)([\w.-]+/[\w.-]+)((?:/[\w./-]+)?)@([\w./+-]+)(["']?)(?:\s*#\s*(?:tag=|version )?(\S+))?\s*$`)
	imageLine     = regexp.MustCompile(`^(\s*(?:-\s*)?"?image"?:\s*["']?|\s*FROM\s+(?:--platform=\S+\s+)?|\s*COPY\s+--from=|\s*(?:-\s*)?uses:\s*["']?docker://)(` + imageName + `)(?::(` + imageTag + `))?(?:@(` + imageDigest + `))?(["']?(?:\s.*)?)$`)
	pinnedImage   = regexp.MustCompile(`^((?:.*[\s"'=(])?)(` + imageName + `):(` + imageTag + `)@(` + imageDigest + `)((?:[\s"'),].*)?)$`)
	annotation    = regexp.MustCompile(`renovate:\s*(.*)$`)
	token         = regexp.MustCompile(`sha256:[0-9a-f]{64}|\b[0-9a-f]{64}\b|\b[0-9a-f]{40}\b|[vV]?\d+(?:\.\d+)+(?:[-+][0-9A-Za-z.+-]*[0-9A-Za-z])?|\bv\d+\b`)
	yamlKeyLine   = regexp.MustCompile(`^(\s*(?:-\s+)?)["']?([A-Za-z_][\w.-]*)["']?:\s*["']?([^"'#\s]*)["']?\s*(?:#.*)?$`)
	jsonPair      = regexp.MustCompile(`^\s*"(@?[^"\s]+)":\s*"[\^~>=<v]*\d[^"\s]*",?$`)
	tomlPair      = regexp.MustCompile(`^\s*"?([A-Za-z0-9][\w.-]*)"?\s*=\s*(?:"|\{.*\bversion\s*=\s*")`)
	pythonPin     = regexp.MustCompile(`^\s*"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*[~>=<!]+[^"]*",?$`)
	assignmentKey = regexp.MustCompile(`^\s*(?:(?:ARG|ENV|export|-)\s+)*["']?([\w.@/-]+)["']?\s*[?:]?[=:]`)
	pythonDivider = regexp.MustCompile(`[-_.]+`)

	chartLockNoise = regexp.MustCompile(`^(?:digest: sha256:[0-9a-f]{64}|generated: "[0-9T:.+Z-]+")$`)

	versionKeys = []string{"version", "targetRevision"}
	imageKeys   = []string{"tag", "newTag", "digest", "newDigest"}

	annotatedDatasources = map[string]facts.Datasource{
		"docker": facts.Container, "github-releases": facts.GitHub, "github-tags": facts.GitHub, "go": facts.Go,
		"npm": facts.NPM, "pypi": facts.PyPI, "crate": facts.Crates,
	}
)

type recognizer func(filePath string, lines hunk, index int, text string) (found pin, skeleton string, ok bool)

func readPins(filePath string, hunks []hunk) (pinChange, []string) {
	var found pinChange
	var unexpected []string
	for _, lines := range hunks {
		for _, block := range lines.changedBlocks() {
			if len(block.added) != len(block.removed) {
				for _, index := range block.added {
					unexpected = append(unexpected, lines[index].text)
				}
				for _, index := range block.removed {
					unexpected = append(unexpected, lines[index].text)
				}
				continue
			}
			for position, added := range block.added {
				removed := block.removed[position]
				if path.Base(filePath) == chartLock && chartLockNoise.MatchString(lines[added].text) && chartLockNoise.MatchString(lines[removed].text) {
					continue
				}
				before, after, ok := readPair(filePath, lines, removed, added)
				if !ok {
					unexpected = append(unexpected, lines[added].text)
					continue
				}
				found.before = append(found.before, before)
				found.after = append(found.after, after)
			}
		}
	}
	return found, unexpected
}

func readPair(filePath string, lines hunk, removed, added int) (before, after pin, ok bool) {
	for _, recognize := range []recognizer{recognizeAction, recognizeImage, recognizeToken} {
		before, beforeSkeleton, beforeOK := recognize(filePath, lines, removed, lines[removed].text)
		after, afterSkeleton, afterOK := recognize(filePath, lines, added, lines[added].text)
		if beforeOK && afterOK && beforeSkeleton == afterSkeleton && before.identity() == after.identity() {
			before.path, after.path = filePath, filePath
			before.changed, after.changed = true, true
			return before, after, true
		}
	}
	return pin{}, pin{}, false
}

func recognizeAction(_ string, _ hunk, _ int, text string) (pin, string, bool) {
	match := actionLine.FindStringSubmatch(text)
	if match == nil {
		return pin{}, "", false
	}
	found := pin{datasource: facts.GitHub, name: match[2], version: match[6]}
	if isCommitHash(match[4]) {
		found.digest = match[4]
	} else {
		found.version = match[4]
	}
	return found, match[1] + match[3] + match[5], true
}

func recognizeImage(_ string, _ hunk, _ int, text string) (pin, string, bool) {
	match := imageLine.FindStringSubmatch(text)
	if match == nil {
		match = pinnedImage.FindStringSubmatch(text)
	}
	if match == nil || match[3] == "" && match[4] == "" {
		return pin{}, "", false
	}
	return pin{datasource: facts.Container, name: match[2], version: match[3], digest: match[4]}, match[1] + tokenMark + match[5], true
}

func recognizeToken(filePath string, lines hunk, index int, text string) (pin, string, bool) {
	found, ok := describe(filePath, lines, index, text)
	if !ok {
		return pin{}, "", false
	}
	skeleton := text
	for _, candidate := range tokens(text) {
		skeleton = strings.Replace(skeleton, candidate, tokenMark, 1)
		if digest, isDigest := asDigest(candidate); isDigest {
			if found.digest != "" && found.digest != digest {
				return pin{}, "", false
			}
			found.digest = digest
			continue
		}
		if found.version != "" && strings.TrimPrefix(found.version, "v") != strings.TrimPrefix(candidate, "v") {
			return pin{}, "", false
		}
		if found.version == "" {
			found.version = candidate
		}
	}
	return found, skeleton, found.version != "" || found.digest != ""
}

func tokens(text string) []string {
	return slices.DeleteFunc(token.FindAllString(text, -1), func(candidate string) bool {
		_, err := netip.ParseAddr(candidate)
		return err == nil
	})
}

func asDigest(candidate string) (string, bool) {
	if strings.HasPrefix(candidate, digestAlgorithm) || isCommitHash(candidate) {
		return candidate, true
	}
	if len(candidate) == contentHashLength && !strings.Contains(candidate, ".") {
		return digestAlgorithm + candidate, true
	}
	return "", false
}

func isCommitHash(text string) bool {
	return len(text) == commitHashLength && strings.Trim(text, "0123456789abcdef") == ""
}

func describe(filePath string, lines hunk, index int, text string) (pin, bool) {
	if found, ok := annotated(lines, index); ok {
		return found, true
	}
	switch path.Base(filePath) {
	case "package.json":
		if match := jsonPair.FindStringSubmatch(text); match != nil {
			return pin{datasource: facts.NPM, name: match[1], manifest: true}, true
		}
	case "Cargo.toml":
		if match := tomlPair.FindStringSubmatch(text); match != nil {
			return pin{datasource: facts.Crates, name: match[1], manifest: true}, true
		}
	case "pyproject.toml":
		if match := pythonPin.FindStringSubmatch(text); match != nil {
			return pin{datasource: facts.PyPI, name: normalizePython(match[1]), manifest: true}, true
		}
	}
	if found, ok := describeYAML(lines, index, text); ok {
		return found, true
	}
	name := strings.TrimSpace(text)
	if match := assignmentKey.FindStringSubmatch(text); match != nil {
		name = match[1]
	} else {
		name = token.ReplaceAllString(name, "*")
	}
	if len(name) > maxNameLength {
		return pin{}, false
	}
	return pin{datasource: facts.Unrecognised, name: filePath + ": " + name}, true
}

func annotated(lines hunk, index int) (pin, bool) {
	for above, seen := index-1, 0; above >= 0 && seen < annotationReach; above-- {
		if lines[above].operation != contextLine {
			continue
		}
		seen++
		match := annotation.FindStringSubmatch(lines[above].text)
		if match == nil {
			continue
		}
		attributes := map[string]string{}
		for _, field := range strings.Fields(match[1]) {
			if key, value, found := strings.Cut(field, "="); found {
				attributes[key] = value
			}
		}
		datasource, known := annotatedDatasources[attributes["datasource"]]
		name := attributes["packageName"]
		if name == "" {
			name = attributes["depName"]
		}
		if !known || name == "" {
			return pin{}, false
		}
		return pin{datasource: datasource, name: name}, true
	}
	return pin{}, false
}

func describeYAML(lines hunk, index int, text string) (pin, bool) {
	match := yamlKeyLine.FindStringSubmatch(text)
	if match == nil {
		return pin{}, false
	}
	siblings := siblingValues(lines, index, len(match[1]))
	switch {
	case slices.Contains(imageKeys, match[2]):
		return describeImageKey(siblings)
	case slices.Contains(versionKeys, match[2]):
		return describeVersionKey(siblings)
	default:
		return pin{}, false
	}
}

func describeImageKey(siblings map[string]string) (pin, bool) {
	for _, key := range []string{"newName", "repository", "image", "url", "name"} {
		name := strings.TrimPrefix(siblings[key], ociScheme)
		if name == "" || strings.Contains(name, "://") {
			continue
		}
		if registry := siblings["registry"]; registry != "" {
			name = registry + "/" + name
		}
		return pin{datasource: facts.Container, name: name}, true
	}
	return pin{}, false
}

func describeVersionKey(siblings map[string]string) (pin, bool) {
	repository := siblings["repoURL"]
	if repository == "" {
		repository = siblings["repository"]
	}
	chart := siblings["chart"]
	if chart == "" {
		chart = siblings["name"]
	}
	trimmed := strings.TrimSuffix(repository, "/")
	switch {
	case repository == "" && siblings["chart"] == "":
		return pin{}, false
	case strings.HasPrefix(trimmed, ociScheme) && chart != "":
		return pin{datasource: facts.Container, name: strings.TrimPrefix(trimmed, ociScheme) + "/" + chart}, true
	case strings.HasPrefix(trimmed, secureScheme+githubHost) && siblings["chart"] == "":
		return pin{datasource: facts.GitHub, name: strings.TrimSuffix(strings.TrimPrefix(trimmed, secureScheme+githubHost), ".git")}, true
	case chart != "":
		return pin{datasource: facts.Helm, registry: trimmed, name: chart}, true
	default:
		return pin{}, false
	}
}

func siblingValues(lines hunk, index, depth int) map[string]string {
	values := map[string]string{}
	collect := func(position int) bool {
		candidate := lines[position]
		match := yamlKeyLine.FindStringSubmatch(candidate.text)
		if candidate.operation != contextLine || match == nil || len(match[1]) > depth {
			return true
		}
		if _, known := values[match[2]]; !known && match[3] != "" {
			values[match[2]] = match[3]
		}
		return !startsItem(match[1]) || len(match[1]) != depth
	}
	if !startsItem(leading(lines[index].text)) {
		for above := index - 1; above >= 0 && collect(above); above-- {
			continue
		}
	}
	for below := index + 1; below < len(lines); below++ {
		prefix := leading(lines[below].text)
		if strings.TrimSpace(lines[below].text) != "" && (len(prefix) < depth || startsItem(prefix) && len(prefix) == depth) {
			break
		}
		collect(below)
	}
	return values
}

func leading(text string) string {
	if match := yamlKeyLine.FindStringSubmatch(text); match != nil {
		return match[1]
	}
	return text[:len(text)-len(strings.TrimLeft(text, " "))]
}

func startsItem(prefix string) bool {
	return strings.Contains(prefix, "-")
}

func normalizePython(name string) string {
	return strings.ToLower(pythonDivider.ReplaceAllString(name, "-"))
}

// VersionsAgree reports whether the version a title announces is one the
// change moves to. Titles that announce no version agree with everything.
func VersionsAgree(title string, updates []facts.Update) bool {
	match := announcedVersion.FindStringSubmatch(strings.ToLower(title))
	if match == nil {
		return true
	}
	announced := strings.TrimPrefix(version.Trim(match[1]), "v")
	return slices.ContainsFunc(updates, func(update facts.Update) bool {
		return announces(announced, strings.TrimPrefix(strings.ToLower(update.NewVersion), "v")) || announces(announced, strings.TrimPrefix(update.NewDigest, digestAlgorithm))
	})
}

var announcedVersion = regexp.MustCompile(`(?:\bto|→|➔|➜)\s+([\^~>=]*v?\d[\w.+-]*|[0-9a-f]{7,40})\b`)

func announces(announced, actual string) bool {
	rest, found := strings.CutPrefix(actual, announced)
	if !found {
		return false
	}
	isHash := len(actual) == commitHashLength || len(actual) == contentHashLength
	return rest == "" || isHash || !strings.ContainsAny(rest[:1], "0123456789")
}
