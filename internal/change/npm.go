package change

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	npmRegistry       = "registry.npmjs.org"
	yarnRegistry      = "registry.yarnpkg.com"
	npmLockVersion    = "3"
	pnpmLockVersion   = `"9.0"`
	modules           = "node_modules/"
	nestedModules     = "/" + modules
	lockVersionField  = "lockfileVersion"
	packagesField     = "packages"
	snapshotsField    = "snapshots"
	importersField    = "importers"
	catalogsField     = "catalogs"
	versionField      = "version"
	integrityField    = "integrity"
	resolvedField     = "resolved"
	resolutionField   = "resolution"
	specifierField    = "specifier"
	slotSeparator     = " > "
	yarnDescriptorGap = ", "
)

var (
	npmDependencyFields = []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}
	npmNotedFields      = []string{"dev", "optional", "devOptional", "peer", "license", "funding", "deprecated"}
	npmFixedFields      = []string{
		"dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta", "engines", "os", "cpu", "libc", "bin",
		"hasInstallScript", "hasShrinkwrap", "bundleDependencies", "inBundle",
	}
	pnpmFixedFields      = []string{"engines", "os", "cpu", "libc", "hasBin", "peerDependencies", "peerDependenciesMeta", "bundledDependencies"}
	pnpmToolFields       = []string{"configDependencies", "packageManagerDependencies"}
	pnpmReferenceFields  = []string{"dependencies", "optionalDependencies"}
	pnpmSnapshotFields   = []string{"transitivePeerDependencies", "optional"}
	npmTarball           = regexp.MustCompile(`^/((?:@[^/]+/)?([^/]+))/-/([^/]+)\.tgz$`)
	aliasTarget          = regexp.MustCompile(`^(?:npm:)?(@?[A-Za-z][^@]*)@`)
	npmIntegrity         = regexp.MustCompile(`^sha(?:1|256|384|512)-[A-Za-z0-9+/]+=*$`)
	pnpmKey              = regexp.MustCompile(`^(@?[^@()]+)@(\d[^()]*)$`)
	yarnField            = regexp.MustCompile(`^ {2}(version|resolved|integrity) "?([^"\s]+)"?$`)
	yarnDependencyHeader = regexp.MustCompile(`^ {2}(?:dependencies|optionalDependencies):$`)
	yarnDependency       = regexp.MustCompile(`^ {4}\S+ \S.*$`)
	yarnDescriptor       = regexp.MustCompile(`^(@?[^@"]+)@([^"]+)$`)
	yarnChecksum         = regexp.MustCompile(`#([0-9a-f]{40})$`)
)

type object = map[string]any

func parseNPMLock(content []byte) lock {
	result := newLock(facts.NPM)
	result.listsRoots = true
	var document object
	if err := json.Unmarshal(content, &document); err != nil {
		result.problem("the file is not valid JSON: %s", content)
		return result
	}
	if canonical(document[lockVersionField]) != npmLockVersion {
		result.problem("only lockfileVersion %s is understood: %s", npmLockVersion, canonical(document))
		return result
	}
	entries, _ := document[packagesField].(object)
	for key, value := range document {
		if key != packagesField {
			result.rest[key] = canonical(value)
		}
	}
	for slot, value := range entries {
		entry, isObject := value.(object)
		switch {
		case !isObject:
			result.problem("%s: %s", slot, canonical(value))
		case !strings.Contains("/"+slot, nestedModules):
			result.addNPMRoot(slot, entry)
		default:
			result.addNPMPackage(slot, entry)
		}
	}
	result.visible = func(slot string) (lockedPackage, bool) { return result.npmVisible(entries, slot) }
	return result
}

// addNPMRoot reads the repository's own package or one of its workspaces.
func (l *lock) addNPMRoot(slot string, entry object) {
	remaining := object{}
	for field, value := range entry {
		dependencies, isObject := value.(object)
		if !slices.Contains(npmDependencyFields, field) || !isObject {
			remaining[field] = value
			continue
		}
		for name, constraint := range dependencies {
			text, _ := constraint.(string)
			l.markDirect(name, text)
			l.roots[slot+slotSeparator+field+slotSeparator+name] = root{name: name, constraint: text}
		}
	}
	l.rest["package "+slot] = canonical(remaining)
}

// markDirect notes a dependency the repository asks for, and the package it
// really is when that has another name.
func (l *lock) markDirect(name, target string) {
	l.direct[name] = true
	if match := aliasTarget.FindStringSubmatch(target); match != nil {
		l.direct[match[1]] = true
	}
}

func (l *lock) addNPMPackage(slot string, entry object) {
	name := slot[strings.LastIndex("/"+slot, nestedModules)+len(modules):]
	release, _ := entry[versionField].(string)
	integrity, hasIntegrity := entry[integrityField].(string)
	resolved, hasResolved := entry[resolvedField].(string)
	if unknown := unknownFields(entry, npmNotedFields, npmFixedFields, []string{versionField, integrityField, resolvedField}); len(unknown) > 0 ||
		release == "" || hasIntegrity && !npmIntegrity.MatchString(integrity) || hasResolved && !isTarballOf(resolved, name, release) {
		l.problem("%s: %s", slot, canonical(entry))
		return
	}
	fixed := only(entry, npmFixedFields)
	fixed[resolvedField] = hasResolved
	installed := lockedPackage{name: name, version: release, slot: slot, fixed: canonical(fixed)}
	if hasIntegrity {
		installed.hashes = []facts.Hash{{Value: integrity}}
	}
	l.packages = append(l.packages, installed)
}

// npmVisible returns the entry a place resolves to, looking upwards like
// Node.js does. It finds nothing when the package around the place is absent.
func (l lock) npmVisible(entries object, slot string) (lockedPackage, bool) {
	split := strings.LastIndex("/"+slot, nestedModules)
	owner, name := strings.TrimSuffix(slot[:split], "/"), slot[split+len(modules):]
	if _, present := entries[owner]; !present {
		return lockedPackage{}, false
	}
	for directory := owner; ; {
		place := strings.TrimPrefix(directory+nestedModules+name, "/")
		if index := slices.IndexFunc(l.packages, func(installed lockedPackage) bool { return installed.slot == place }); index >= 0 {
			return l.packages[index], true
		}
		if directory == "" {
			return lockedPackage{}, false
		}
		directory = strings.TrimSuffix(directory[:max(strings.LastIndex("/"+directory, nestedModules), 0)], "/")
	}
}

func isTarballOf(resolved, name, release string) bool {
	parsed, err := url.Parse(resolved)
	if err != nil || parsed.Scheme != "https" || parsed.Host != npmRegistry && parsed.Host != yarnRegistry || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return false
	}
	match := npmTarball.FindStringSubmatch(parsed.Path)
	return match != nil && match[1] == name && match[3] == match[2]+"-"+release
}

// integrityOfSHA1 writes the checksum of an address the way registries publish it.
func integrityOfSHA1(checksum string) string {
	raw, err := hex.DecodeString(checksum)
	if err != nil {
		return checksum
	}
	return "sha1-" + base64.StdEncoding.EncodeToString(raw)
}

func unknownFields(entry object, known ...[]string) []string {
	var unknown []string
	for field := range entry {
		if !slices.Contains(slices.Concat(known...), field) {
			unknown = append(unknown, field)
		}
	}
	return unknown
}

func only(entry object, fields []string) object {
	selected := object{}
	for _, field := range fields {
		if value, found := entry[field]; found {
			selected[field] = value
		}
	}
	return selected
}

// parsePNPMLock reads every document of the file: pnpm keeps its own version
// in one and the packages of the repository in another.
func parsePNPMLock(content []byte) lock {
	result := newLock(facts.NPM)
	result.listsRoots = true
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	for number := 1; ; number++ {
		var document object
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return result
		}
		if err != nil || canonical(document[lockVersionField]) != pnpmLockVersion {
			result.problem("only valid documents with lockfileVersion %s are understood: %s", pnpmLockVersion, content)
			return result
		}
		result.addPNPMDocument(fmt.Sprintf("document %d%s", number, slotSeparator), document)
	}
}

func (l *lock) addPNPMDocument(slot string, document object) {
	for key, value := range document {
		if !slices.Contains([]string{packagesField, snapshotsField, importersField, catalogsField}, key) {
			l.rest[slot+key] = canonical(value)
		}
	}
	snapshots, _ := document[snapshotsField].(object)
	l.addPNPMRoots(slot, document, snapshots)
	references := l.pnpmReferences(snapshots)
	packages, _ := document[packagesField].(object)
	for key, value := range packages {
		entry, _ := value.(object)
		resolution, _ := entry[resolutionField].(object)
		integrity, _ := resolution[integrityField].(string)
		match := pnpmKey.FindStringSubmatch(key)
		if _, tied := references[key]; match == nil || !tied || len(resolution) != 1 || !npmIntegrity.MatchString(integrity) || len(unknownFields(entry, pnpmFixedFields, npmNotedFields, []string{resolutionField})) > 0 {
			l.problem("%s: %s", key, canonical(value))
			delete(references, key)
			continue
		}
		l.packages = append(l.packages, lockedPackage{
			name: match[1], version: match[2], hashes: []facts.Hash{{Value: integrity}}, fixed: canonical(only(entry, pnpmFixedFields)), refs: references[key],
		})
		delete(references, key)
	}
	for key, value := range references {
		l.problem("snapshot %s: %s", key, canonical(value))
	}
}

func (l *lock) addPNPMRoots(slot string, document, snapshots object) {
	importers, _ := document[importersField].(object)
	for directory, value := range importers {
		sections, _ := value.(object)
		remaining := object{}
		for section, dependencies := range sections {
			if slices.Contains(npmDependencyFields, section) || slices.Contains(pnpmToolFields, section) {
				l.addPNPMRootSection(slot+directory+slotSeparator+section, dependencies, snapshots)
				remaining[section] = "see above"
				continue
			}
			remaining[section] = dependencies
		}
		l.rest[slot+"importer "+directory] = canonical(remaining)
	}
	catalogs, _ := document[catalogsField].(object)
	for name, dependencies := range catalogs {
		l.addPNPMRootSection(slot+"catalog "+name, dependencies, nil)
	}
}

func (l *lock) addPNPMRootSection(slot string, value any, snapshots object) {
	dependencies, _ := value.(object)
	for name, value := range dependencies {
		entry, _ := value.(object)
		constraint, hasConstraint := entry[specifierField].(string)
		installed, hasVersion := entry[versionField].(string)
		release, plain := pnpmVersion(installed)
		l.markDirect(name, installed)
		if _, present := snapshots[name+"@"+installed]; !hasConstraint || !hasVersion || len(entry) != 2 || !plain || snapshots != nil && !present {
			l.problem("%s%s%s: %s", slot, slotSeparator, name, canonical(value))
			continue
		}
		l.roots[slot+slotSeparator+name] = root{name: name, constraint: constraint, version: release}
	}
}

// pnpmVersion strips the peers from a resolved version. A link to a local
// directory or to a package of another name is not plain.
func pnpmVersion(text string) (release string, plain bool) {
	release, _, _ = strings.Cut(text, "(")
	isNumber := release != "" && release[0] >= '0' && release[0] <= '9'
	return release, isNumber
}

func (l *lock) pnpmReferences(snapshots object) map[string]map[string][]string {
	references := map[string]map[string][]string{}
	for key, value := range snapshots {
		base, _, _ := strings.Cut(key, "(")
		if references[base] == nil {
			references[base] = map[string][]string{}
		}
		entry, isObject := value.(object)
		if value == nil {
			entry, isObject = object{}, true
		}
		if !isObject || len(unknownFields(entry, pnpmReferenceFields, pnpmSnapshotFields)) > 0 {
			l.problem("snapshot %s: %s", key, canonical(value))
			continue
		}
		for _, field := range pnpmReferenceFields {
			dependencies, _ := entry[field].(object)
			for name, target := range dependencies {
				text, _ := target.(string)
				release, plain := pnpmVersion(text)
				if _, present := snapshots[name+"@"+text]; !plain || !present {
					l.problem("snapshot %s%s%s: %s", key, slotSeparator, name, canonical(target))
					continue
				}
				if !slices.Contains(references[base][name], release) {
					references[base][name] = append(references[base][name], release)
					slices.Sort(references[base][name])
				}
			}
		}
	}
	return references
}

func parseYarnLock(content []byte) lock {
	result := newLock(facts.NPM)
	for block := range strings.SplitSeq(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n\n") {
		lines := slices.DeleteFunc(strings.Split(block, "\n"), func(text string) bool { return text == "" || strings.HasPrefix(text, "#") })
		if len(lines) > 0 && !result.addYarnEntry(lines) {
			result.problem("%s", strings.Join(lines, "\n"))
		}
	}
	return result
}

func (l *lock) addYarnEntry(lines []string) bool {
	header, isHeader := strings.CutSuffix(lines[0], ":")
	fields := map[string]string{}
	var dependencies []string
	inDependencies := false
	for _, text := range lines[1:] {
		match := yarnField.FindStringSubmatch(text)
		switch {
		case match != nil && fields[match[1]] == "":
			fields[match[1]] = match[2]
			inDependencies = false
		case yarnDependencyHeader.MatchString(text) && !slices.Contains(dependencies, text):
			inDependencies = true
			dependencies = append(dependencies, text)
		case inDependencies && yarnDependency.MatchString(text):
			dependencies = append(dependencies, text)
		default:
			return false
		}
	}
	if !isHeader || fields[versionField] == "" || fields[integrityField] != "" && !npmIntegrity.MatchString(fields[integrityField]) {
		return false
	}
	var installed []lockedPackage
	for descriptor := range strings.SplitSeq(header, yarnDescriptorGap) {
		match := yarnDescriptor.FindStringSubmatch(strings.Trim(descriptor, `"`))
		if match == nil || !version.Satisfies(match[2], fields[versionField], false) || !isTarballOf(yarnChecksum.ReplaceAllString(fields[resolvedField], ""), match[1], fields[versionField]) {
			return false
		}
		entry := lockedPackage{name: match[1], version: fields[versionField], slot: match[0], fixed: strings.Join(dependencies, "\n")}
		if fields[integrityField] != "" {
			entry.hashes = []facts.Hash{{Value: fields[integrityField]}}
			if match := yarnChecksum.FindStringSubmatch(fields[resolvedField]); match != nil {
				entry.hashes = append(entry.hashes, facts.Hash{Value: integrityOfSHA1(match[1])})
			}
		}
		installed = append(installed, entry)
	}
	l.packages = append(l.packages, installed...)
	return true
}
