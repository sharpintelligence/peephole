package change

import (
	"cmp"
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
	secureScheme      = "https://"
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
	jsonPair      = regexp.MustCompile(`^\s*"(@?[^"\s]+)":\s*"([\^~>=<v]*\d[^"\s]*)",?$`)
	tomlPair      = regexp.MustCompile(`^\s*"?([A-Za-z0-9][\w.-]*)"?\s*=\s*(?:|\{.*\bversion\s*=\s*)"([^"]*)"`)
	pythonPin     = regexp.MustCompile(`^\s*"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*([~>=<!]+[^"]*)",?$`)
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

// linePin is the one pin a line holds. Skeleton is the rest of the line.
type linePin struct {
	subject
	pin
	manifest bool
	skeleton string
}

type recognizer func(filePath string, lines hunk, index int, text string) (linePin, bool)

// readPins explains each changed line by the line it replaces. Both must hold
// the same package and differ in nothing but its version and digest.
func readPins(filePath string, hunks []hunk) findings {
	var found findings
	for _, lines := range hunks {
		for _, block := range lines.changedBlocks() {
			if len(block.added) != len(block.removed) {
				for _, index := range block.added {
					found.unexpected = append(found.unexpected, lines[index].text)
				}
				for _, index := range block.removed {
					found.unexpected = append(found.unexpected, lines[index].text)
				}
				continue
			}
			for position, added := range block.added {
				removed := block.removed[position]
				if path.Base(filePath) == chartLock && chartLockNoise.MatchString(lines[added].text) && chartLockNoise.MatchString(lines[removed].text) {
					continue
				}
				entry, isManifest, ok := readPair(filePath, lines, removed, added)
				if !ok {
					found.unexpected = append(found.unexpected, lines[added].text)
					continue
				}
				if isManifest {
					found.manifests = append(found.manifests, entry)
					continue
				}
				found.moves = joinSplitPin(found.moves, entry)
			}
		}
	}
	return found
}

// joinSplitPin puts a version and a digest that stand on separate lines back together.
func joinSplitPin(moves []move, next move) []move {
	for index := range moves {
		known := &moves[index]
		if known.subject == next.subject && complementary(*known.before, *next.before) && complementary(known.after, next.after) {
			known.before.version, known.before.digest = cmp.Or(known.before.version, next.before.version), cmp.Or(known.before.digest, next.before.digest)
			known.after.version, known.after.digest = cmp.Or(known.after.version, next.after.version), cmp.Or(known.after.digest, next.after.digest)
			return moves
		}
	}
	return append(moves, next)
}

func complementary(first, second pin) bool {
	versionOnly := first.version != "" && first.digest == "" && second.version == "" && second.digest != ""
	digestOnly := first.version == "" && first.digest != "" && second.version != "" && second.digest == ""
	return versionOnly || digestOnly
}

func readPair(filePath string, lines hunk, removed, added int) (entry move, isManifest, ok bool) {
	for _, recognize := range []recognizer{recognizeAction, recognizeImage, recognizeToken} {
		before, beforeOK := recognize(filePath, lines, removed, lines[removed].text)
		after, afterOK := recognize(filePath, lines, added, lines[added].text)
		if beforeOK && afterOK && before.skeleton == after.skeleton && before.subject == after.subject {
			return move{subject: after.subject, before: &before.pin, after: after.pin, path: filePath}, after.manifest, true
		}
	}
	return move{}, false, false
}

func recognizeAction(_ string, _ hunk, _ int, text string) (linePin, bool) {
	match := actionLine.FindStringSubmatch(text)
	if match == nil {
		return linePin{}, false
	}
	found := linePin{subject: subject{datasource: facts.GitHub, name: match[2]}, pin: pin{version: match[6]}, skeleton: match[1] + match[3] + match[5]}
	if isCommitHash(match[4]) {
		found.digest = match[4]
	} else {
		found.version = match[4]
	}
	return found, true
}

func recognizeImage(_ string, _ hunk, _ int, text string) (linePin, bool) {
	match := imageLine.FindStringSubmatch(text)
	if match == nil {
		match = pinnedImage.FindStringSubmatch(text)
	}
	if match == nil || match[3] == "" && match[4] == "" {
		return linePin{}, false
	}
	return linePin{
		subject: subject{datasource: facts.Container, name: match[2]}, pin: pin{version: match[3], digest: match[4]}, skeleton: match[1] + tokenMark + match[5],
	}, true
}

func recognizeToken(filePath string, lines hunk, index int, text string) (linePin, bool) {
	found, ok := describe(filePath, lines, index, text)
	if !ok {
		return linePin{}, false
	}
	found.skeleton = text
	for _, candidate := range tokens(text) {
		found.skeleton = strings.Replace(found.skeleton, candidate, tokenMark, 1)
		if digest, isDigest := asDigest(candidate); isDigest {
			if found.digest != "" && found.digest != digest {
				return linePin{}, false
			}
			found.digest = digest
			continue
		}
		if found.version != "" && strings.TrimPrefix(found.version, "v") != strings.TrimPrefix(candidate, "v") {
			return linePin{}, false
		}
		if found.version == "" {
			found.version = candidate
		}
	}
	return found, found.version != "" || found.digest != ""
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

func describe(filePath string, lines hunk, index int, text string) (linePin, bool) {
	if found, ok := annotated(lines, index); ok {
		return found, true
	}
	switch path.Base(filePath) {
	case "package.json":
		if match := jsonPair.FindStringSubmatch(text); match != nil {
			return linePin{subject: subject{datasource: facts.NPM, name: match[1]}, pin: pin{constraint: match[2]}, manifest: true}, true
		}
	case "Cargo.toml":
		if match := tomlPair.FindStringSubmatch(text); match != nil {
			return linePin{subject: subject{datasource: facts.Crates, name: match[1]}, pin: pin{constraint: match[2]}, manifest: true}, true
		}
	case "pyproject.toml":
		if match := pythonPin.FindStringSubmatch(text); match != nil {
			return linePin{subject: subject{datasource: facts.PyPI, name: normalizePython(match[1])}, pin: pin{constraint: match[2]}, manifest: true}, true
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
		return linePin{}, false
	}
	return linePin{subject: subject{datasource: facts.Unrecognised, name: filePath + ": " + name}}, true
}

func annotated(lines hunk, index int) (linePin, bool) {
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
			return linePin{}, false
		}
		return linePin{subject: subject{datasource: datasource, name: name}}, true
	}
	return linePin{}, false
}

func describeYAML(lines hunk, index int, text string) (linePin, bool) {
	match := yamlKeyLine.FindStringSubmatch(text)
	if match == nil {
		return linePin{}, false
	}
	siblings := siblingValues(lines, index, len(match[1]))
	switch {
	case slices.Contains(imageKeys, match[2]):
		return describeImageKey(siblings)
	case slices.Contains(versionKeys, match[2]):
		return describeVersionKey(siblings)
	default:
		return linePin{}, false
	}
}

func describeImageKey(siblings map[string]string) (linePin, bool) {
	for _, key := range []string{"newName", "repository", "image", "url", "name"} {
		name := strings.TrimPrefix(siblings[key], ociScheme)
		if name == "" || strings.Contains(name, "://") {
			continue
		}
		if registry := siblings["registry"]; registry != "" {
			name = registry + "/" + name
		}
		return linePin{subject: subject{datasource: facts.Container, name: name}}, true
	}
	return linePin{}, false
}

func describeVersionKey(siblings map[string]string) (linePin, bool) {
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
		return linePin{}, false
	case strings.HasPrefix(trimmed, ociScheme) && chart != "":
		return linePin{subject: subject{datasource: facts.Container, name: strings.TrimPrefix(trimmed, ociScheme) + "/" + chart}}, true
	case strings.HasPrefix(trimmed, secureScheme+githubHost) && siblings["chart"] == "":
		return linePin{subject: subject{datasource: facts.GitHub, name: strings.TrimSuffix(strings.TrimPrefix(trimmed, secureScheme+githubHost), ".git")}}, true
	case chart != "":
		return linePin{subject: subject{datasource: facts.Helm, registry: trimmed, name: chart}}, true
	default:
		return linePin{}, false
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
		if commit := goCommit.FindStringSubmatch(update.NewVersion); commit != nil && strings.HasPrefix(announced, commit[1][:shortestCommit]) {
			return strings.HasPrefix(commit[1], announced) || strings.HasPrefix(announced, commit[1])
		}
		return announces(announced, strings.TrimPrefix(strings.ToLower(update.NewVersion), "v")) || announces(announced, strings.TrimPrefix(update.NewDigest, digestAlgorithm))
	})
}

const shortestCommit = 7

var goCommit = regexp.MustCompile(`-([0-9a-f]{12})$`)

var announcedVersion = regexp.MustCompile(`(?:\bto|→|➔|➜)\s+([\^~>=]*v?\d[\w.+-]*|[0-9a-f]{7,40})\b`)

func announces(announced, actual string) bool {
	rest, found := strings.CutPrefix(actual, announced)
	if !found {
		return false
	}
	isHash := len(actual) == commitHashLength || len(actual) == contentHashLength
	return rest == "" || isHash || !strings.ContainsAny(rest[:1], "0123456789")
}
