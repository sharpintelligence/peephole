package change

import (
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

type reader func(filePath string, hunks []hunk) (pinChange, []string)

// lockEntries reads one side of a hunk. It returns the pins it found and the
// indexes of lines whose hashes belong to one of them.
type lockEntries func(filePath string, side hunk) (pins []pin, attributed []int)

const (
	goModuleHash = "module"
	goFileHash   = "go.mod"
	npmRegistry  = "registry.npmjs.org"
	yarnRegistry = "registry.yarnpkg.com"
	secureScheme = "https://"
	npmAlias     = "npm:"
)

var (
	readers = map[string]reader{
		"go.mod":              readGoMod,
		"go.sum":              lockReader(goSumEntries),
		"package-lock.json":   lockReader(npmLockEntries),
		"npm-shrinkwrap.json": lockReader(npmLockEntries),
		"yarn.lock":           lockReader(npmLockEntries),
		"pnpm-lock.yaml":      lockReader(pnpmLockEntries),
		"Cargo.lock":          lockReader(tomlLockEntries(facts.Crates)),
		"uv.lock":             lockReader(tomlLockEntries(facts.PyPI)),
		"poetry.lock":         lockReader(tomlLockEntries(facts.PyPI)),
	}

	knownHosts = []string{
		npmRegistry, yarnRegistry, "pypi.org", "files.pythonhosted.org", "crates.io", "index.crates.io", "static.crates.io",
	}

	requirementsFile = regexp.MustCompile(`(?i)requirements[^/]*\.(?:txt|in)$`)
	contentHash      = regexp.MustCompile(`\bsha(?:1|256|384|512)-[A-Za-z0-9+/]{20,}=*|\bh1:[A-Za-z0-9+/]{43}=|\b[0-9a-f]{40,}\b`)
	address          = regexp.MustCompile(`[a-z][a-z0-9+]*://[^\s"'<>,)}\]]+`)

	goSumLine       = regexp.MustCompile(`^(\S+) (v[^\s/]+)(/go\.mod)? (h1:[A-Za-z0-9+/]{43}=)$`)
	resolvedLine    = regexp.MustCompile(`^\s*"?resolved"?:? "?(https://[^"#\s]+)(?:#[0-9a-f]{40})?"?,?$`)
	integrityLine   = regexp.MustCompile(`^\s*"?integrity"?:? "?(sha(?:1|256|384|512)-[A-Za-z0-9+/]+=*)"?,?$`)
	npmLockKey      = regexp.MustCompile(`^\s*"(?:[^"]*/)?node_modules/((?:@[^/"]+/)?[^/"]+)": \{$`)
	yarnLockKey     = regexp.MustCompile(`^["@A-Za-z0-9].*@.*:$`)
	yarnSpecifier   = regexp.MustCompile(`^(@?[^@]+)@(.*)$`)
	pnpmAlias       = regexp.MustCompile(`^\s+\S+: ['"]?@?[A-Za-z][^\s@():]*@\d`)
	npmTarball      = regexp.MustCompile(`^/((?:@[^/]+/)?([^/]+))/-/([^/]+)\.tgz$`)
	pnpmKey         = regexp.MustCompile(`^ {2}'?/?(@?[^@'\s]+)@(\d[^:'(\s]*)'?:$`)
	pnpmSource      = regexp.MustCompile(`^ {4}resolution:`)
	pnpmResolution  = regexp.MustCompile(`^ {4}resolution: \{integrity: (sha(?:1|256|384|512)-[A-Za-z0-9+/]+=*)\}$`)
	tomlTable       = regexp.MustCompile(`^\[\[?[^\]]+\]\]?$`)
	tomlName        = regexp.MustCompile(`^name = "([^"]+)"$`)
	tomlVersion     = regexp.MustCompile(`^version = "([^"]+)"$`)
	tomlChecksum    = regexp.MustCompile(`^checksum = "([0-9a-f]{64})"$`)
	tomlFileHash    = regexp.MustCompile(`hash = "sha256:([0-9a-f]{64})"`)
	pythonFile      = regexp.MustCompile(`(?:/|file = ")([A-Za-z0-9][A-Za-z0-9._]*)-(\d[A-Za-z0-9.!+_]*)(?:-[^"/]+\.whl|\.tar\.gz)"`)
	requirementLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\#]+)\s*(?:;[^\\#]*)?(?:#.*)?\\?$`)
	requirementHash = regexp.MustCompile(`^\s+--hash=sha256:([0-9a-f]{64})\s*\\?$`)
	requirementNote = regexp.MustCompile(`^\s*(?:#.*)?$`)
	goRequirement   = regexp.MustCompile(`^\s*(?:require\s+)?([^\s"]+\.[^\s"]+)\s+(v\d\S*)(?:\s*//\s*(indirect))?$`)
	goModStructure  = regexp.MustCompile(`^\s*(?:require \(|\))?\s*$`)
)

func readerFor(filePath string) reader {
	base := path.Base(filePath)
	if known, found := readers[base]; found {
		return known
	}
	if requirementsFile.MatchString(base) {
		return readRequirements
	}
	return readPins
}

func lockReader(entries lockEntries) reader {
	return func(filePath string, hunks []hunk) (pinChange, []string) {
		var found pinChange
		var unexpected []string
		hosts := hostsBefore(hunks)
		for _, lines := range hunks {
			before, _ := entries(filePath, lines.side(removedLine))
			side := lines.side(addedLine)
			after, attributed := entries(filePath, side)
			found.before = append(found.before, before...)
			found.after = append(found.after, after...)
			for index, candidate := range side {
				if candidate.operation != addedLine {
					continue
				}
				stray := contentHash.MatchString(candidate.text) && !slices.Contains(attributed, index)
				if stray || foreignHost(candidate.text, hosts) || pnpmAlias.MatchString(candidate.text) {
					unexpected = append(unexpected, candidate.text)
				}
			}
		}
		return found, unexpected
	}
}

func hostsBefore(hunks []hunk) []string {
	hosts := slices.Clone(knownHosts)
	for _, lines := range hunks {
		for _, candidate := range lines {
			if candidate.operation == addedLine {
				continue
			}
			for _, raw := range address.FindAllString(candidate.text, -1) {
				if parsed, err := url.Parse(raw); err == nil {
					hosts = append(hosts, parsed.Host)
				}
			}
		}
	}
	return hosts
}

func foreignHost(text string, hosts []string) bool {
	return slices.ContainsFunc(address.FindAllString(text, -1), func(raw string) bool {
		parsed, err := url.Parse(raw)
		return err != nil || !slices.Contains(hosts, parsed.Host)
	})
}

func goSumEntries(filePath string, side hunk) (pins []pin, attributed []int) {
	for index, candidate := range side {
		match := goSumLine.FindStringSubmatch(candidate.text)
		if match == nil {
			continue
		}
		label := goModuleHash
		if match[3] != "" {
			label = goFileHash
		}
		attributed = append(attributed, index)
		pins = append(pins, pin{
			datasource: facts.Go, name: match[1], version: match[2], path: filePath,
			hashes: []facts.Hash{{Label: label, Value: match[4]}}, changed: candidate.operation != contextLine,
		})
	}
	return pins, attributed
}

func npmLockEntries(filePath string, side hunk) (pins []pin, attributed []int) {
	current, holder := -1, ""
	for index, candidate := range side {
		changed := candidate.operation != contextLine
		if name, ok := npmEntryName(candidate.text); ok {
			current, holder = -1, name
			continue
		}
		if match := resolvedLine.FindStringSubmatch(candidate.text); match != nil {
			current = -1
			if entry, ok := npmTarballPin(match[1]); ok && entry.name == holder {
				entry.path, entry.changed = filePath, changed
				pins = append(pins, entry)
				current = len(pins) - 1
				attributed = append(attributed, index)
			}
			continue
		}
		if match := integrityLine.FindStringSubmatch(candidate.text); match != nil && current >= 0 {
			pins[current].hashes = append(pins[current].hashes, facts.Hash{Value: match[1]})
			pins[current].changed = pins[current].changed || changed
			attributed = append(attributed, index)
			current = -1
		}
	}
	return pins, attributed
}

// npmEntryName returns the name an entry is installed under. It is empty when
// the entry stands for another package or for several.
func npmEntryName(text string) (name string, isEntry bool) {
	if match := npmLockKey.FindStringSubmatch(text); match != nil {
		return match[1], true
	}
	if !yarnLockKey.MatchString(text) {
		return "", false
	}
	for specifier := range strings.SplitSeq(strings.TrimSuffix(text, ":"), ", ") {
		match := yarnSpecifier.FindStringSubmatch(strings.Trim(specifier, `"`))
		if match == nil || name != "" && match[1] != name || strings.HasPrefix(match[2], npmAlias) {
			return "", true
		}
		name = match[1]
	}
	return name, true
}

func npmTarballPin(raw string) (pin, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host != npmRegistry && parsed.Host != yarnRegistry {
		return pin{}, false
	}
	match := npmTarball.FindStringSubmatch(parsed.Path)
	if match == nil {
		return pin{}, false
	}
	release, found := strings.CutPrefix(match[3], match[2]+"-")
	return pin{datasource: facts.NPM, name: match[1], version: release}, found
}

func pnpmLockEntries(filePath string, side hunk) (pins []pin, attributed []int) {
	for index, candidate := range side {
		match := pnpmKey.FindStringSubmatch(candidate.text)
		if match == nil || index+1 == len(side) || !pnpmSource.MatchString(side[index+1].text) {
			continue
		}
		entry := pin{datasource: facts.NPM, name: match[1], version: match[2], path: filePath, changed: candidate.operation != contextLine}
		if resolution := pnpmResolution.FindStringSubmatch(side[index+1].text); resolution != nil {
			entry.hashes = []facts.Hash{{Value: resolution[1]}}
			entry.changed = entry.changed || side[index+1].operation != contextLine
			attributed = append(attributed, index+1)
		}
		pins = append(pins, entry)
	}
	return pins, attributed
}

func tomlLockEntries(datasource facts.Datasource) lockEntries {
	return func(filePath string, side hunk) (pins []pin, attributed []int) {
		name, current := "", -1
		for index, candidate := range side {
			changed := candidate.operation != contextLine
			switch {
			case tomlTable.MatchString(candidate.text):
				name, current = "", -1
			case tomlName.MatchString(candidate.text):
				name = tomlName.FindStringSubmatch(candidate.text)[1]
			case tomlVersion.MatchString(candidate.text) && name != "":
				pins = append(pins, pin{
					datasource: datasource, name: name, version: tomlVersion.FindStringSubmatch(candidate.text)[1],
					path: filePath, changed: changed,
				})
				current = len(pins) - 1
			default:
				hashes := tomlHashes(candidate.text)
				if len(hashes) == 0 {
					continue
				}
				if current < 0 {
					entry, ok := pythonFilePin(candidate.text)
					if !ok {
						continue
					}
					entry.path = filePath
					pins = append(pins, entry)
					current = len(pins) - 1
				}
				pins[current].hashes = append(pins[current].hashes, hashes...)
				pins[current].changed = pins[current].changed || changed
				attributed = append(attributed, index)
			}
		}
		return pins, attributed
	}
}

func pythonFilePin(text string) (pin, bool) {
	match := pythonFile.FindStringSubmatch(text)
	if match == nil {
		return pin{}, false
	}
	return pin{datasource: facts.PyPI, name: normalizePython(match[1]), version: match[2]}, true
}

func tomlHashes(text string) []facts.Hash {
	var hashes []facts.Hash
	if match := tomlChecksum.FindStringSubmatch(text); match != nil {
		hashes = append(hashes, facts.Hash{Value: match[1]})
	}
	for _, match := range tomlFileHash.FindAllStringSubmatch(text, -1) {
		hashes = append(hashes, facts.Hash{Value: match[1]})
	}
	return hashes
}

func readRequirements(filePath string, hunks []hunk) (pinChange, []string) {
	found, unexpected := lockReader(requirementEntries)(filePath, hunks)
	for _, lines := range hunks {
		for _, candidate := range lines {
			if candidate.operation != contextLine && !requirementLine.MatchString(candidate.text) &&
				!requirementHash.MatchString(candidate.text) && !requirementNote.MatchString(candidate.text) {
				unexpected = append(unexpected, candidate.text)
			}
		}
	}
	return found, unexpected
}

func requirementEntries(filePath string, side hunk) (pins []pin, attributed []int) {
	current := -1
	for index, candidate := range side {
		changed := candidate.operation != contextLine
		if match := requirementLine.FindStringSubmatch(candidate.text); match != nil {
			pins = append(pins, pin{datasource: facts.PyPI, name: normalizePython(match[1]), version: match[2], path: filePath, changed: changed})
			current = len(pins) - 1
			continue
		}
		if match := requirementHash.FindStringSubmatch(candidate.text); match != nil && current >= 0 {
			pins[current].hashes = append(pins[current].hashes, facts.Hash{Value: match[1]})
			pins[current].changed = pins[current].changed || changed
			attributed = append(attributed, index)
		}
	}
	return pins, attributed
}

func readGoMod(filePath string, hunks []hunk) (pinChange, []string) {
	var found pinChange
	var unexpected []string
	for _, lines := range hunks {
		for _, candidate := range lines {
			match := goRequirement.FindStringSubmatch(candidate.text)
			switch {
			case candidate.operation == contextLine:
			case match != nil:
				entry := pin{
					datasource: facts.Go, name: match[1], version: match[2], indirect: match[3] != "",
					manifest: true, changed: true, path: filePath,
				}
				if candidate.operation == addedLine {
					found.after = append(found.after, entry)
				} else {
					found.before = append(found.before, entry)
				}
			case !goModStructure.MatchString(candidate.text):
				unexpected = append(unexpected, candidate.text)
			}
		}
	}
	return found, unexpected
}
