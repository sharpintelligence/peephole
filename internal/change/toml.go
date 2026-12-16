package change

import (
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	packageField       = "package"
	metadataField      = "metadata"
	nameField          = "name"
	sourceField        = "source"
	hashField          = "hash"
	dependenciesField  = "dependencies"
	checksumField      = "checksum"
	contentHashField   = "content-hash"
	registryField      = "registry"
	urlField           = "url"
	fileField          = "file"
	pythonIndex        = "https://pypi.org/simple"
	pythonFilesHost    = "files.pythonhosted.org"
	sha256Prefix       = "sha256:"
	unknownVersionNote = "?"
)

var (
	cargoSources = []string{"registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"}
	cargoFields  = []string{nameField, versionField, sourceField, checksumField, dependenciesField}

	uvFileFields       = []string{urlField, hashField, "size", "upload-time"}
	uvGroupFields      = []string{"optional-dependencies", "dev-dependencies"}
	uvFields           = []string{nameField, versionField, sourceField, "sdist", "wheels", dependenciesField, "optional-dependencies", "dev-dependencies", "resolution-markers", metadataField}
	uvLocalSources     = []string{"virtual", "editable", "directory"}
	uvRequirementLists = []string{"requires-dist", "requires-dev"}

	poetryNotedFields = []string{"description", "optional", "python-versions", "groups", "category"}
	poetryFixedFields = []string{"markers", dependenciesField, "extras"}

	hexHash    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	pythonFile = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._]*)-(\d[A-Za-z0-9.!+_]*?)(?:-[^/]+\.whl|\.tar\.gz|\.zip)$`)
)

func decodeTOML(result *lock, content []byte) (document object, packages []object, ok bool) {
	if err := toml.Unmarshal(content, &document); err != nil {
		result.problem("the file is not valid TOML: %s", content)
		return nil, nil, false
	}
	packages, _ = document[packageField].([]object)
	for key, value := range document {
		if key != packageField {
			result.rest[key] = canonical(value)
		}
	}
	return document, packages, true
}

func text(entry object, field string) string {
	value, _ := entry[field].(string)
	return value
}

func tables(value any) []object {
	switch list := value.(type) {
	case []object:
		return list
	case []any:
		var found []object
		for _, item := range list {
			if table, isTable := item.(object); isTable {
				found = append(found, table)
			}
		}
		return found
	default:
		return nil
	}
}

func parseCargoLock(content []byte) lock {
	result := newLock(facts.Crates)
	result.listsRoots = true
	_, packages, ok := decodeTOML(&result, content)
	if !ok {
		return result
	}
	for _, entry := range packages {
		name, source, checksum := text(entry, nameField), text(entry, sourceField), text(entry, checksumField)
		local := source == "" && checksum == ""
		if name == "" || text(entry, versionField) == "" || len(unknownFields(entry, cargoFields)) > 0 || !local && !slices.Contains(cargoSources, source) || checksum != "" && !hexHash.MatchString(checksum) {
			result.problem("%s: %s", name, canonical(entry))
			continue
		}
		installed := lockedPackage{name: name, version: text(entry, versionField), local: local}
		if checksum != "" {
			installed.hashes = []facts.Hash{{Value: checksum}}
		}
		if installed.refs, installed.fixed, ok = cargoReferences(entry, packages); !ok {
			result.problem("%s: %s", name, canonical(entry))
			continue
		}
		if local {
			installed.slot = localSlot
			for dependency := range installed.refs {
				result.direct[dependency] = true
			}
		}
		result.packages = append(result.packages, installed)
	}
	return result
}

// cargoReferences resolves "name", "name version" and "name version (source)".
// Cargo leaves out what is not ambiguous.
func cargoReferences(entry object, packages []object) (references map[string][]string, fixed string, ok bool) {
	references = map[string][]string{}
	list, _ := entry[dependenciesField].([]any)
	var sources []string
	for _, value := range list {
		dependency, _ := value.(string)
		fields := strings.SplitN(dependency, " ", 3)
		release := soleVersion(packages, fields[0])
		if len(fields) > 1 {
			release = fields[1]
		}
		if len(fields) > 2 {
			sources = append(sources, dependency)
		}
		if slices.Contains(references[fields[0]], release) {
			return nil, "", false
		}
		references[fields[0]] = append(references[fields[0]], release)
	}
	return references, strings.Join(sources, "\n"), true
}

func soleVersion(packages []object, name string) string {
	found := ""
	for _, candidate := range packages {
		if text(candidate, nameField) != name {
			continue
		}
		if found != "" {
			return unknownVersionNote
		}
		found = text(candidate, versionField)
	}
	return found
}

func parseUVLock(content []byte) lock {
	result := newLock(facts.PyPI)
	result.listsRoots = true
	_, packages, ok := decodeTOML(&result, content)
	if !ok {
		return result
	}
	for _, entry := range packages {
		name := text(entry, nameField)
		source, _ := entry[sourceField].(object)
		local := slices.ContainsFunc(uvLocalSources, func(kind string) bool { return source[kind] != nil })
		hashes, filesOK := uvFiles(entry, name)
		if name == "" || len(unknownFields(entry, uvFields)) > 0 || len(source) != 1 || !local && (text(source, registryField) != pythonIndex || text(entry, versionField) == "") || !filesOK {
			result.problem("%s: %s", name, canonical(entry))
			continue
		}
		installed := lockedPackage{name: name, version: text(entry, versionField), hashes: hashes, local: local}
		installed.refs, installed.fixed = uvReferences(entry, packages)
		if local {
			installed.slot = localSlot
			for dependency := range installed.refs {
				result.direct[dependency] = true
			}
			metadata, _ := entry[metadataField].(object)
			remaining := result.addUVRoots(name, metadata)
			installed.fixed += canonical(source) + remaining
		}
		result.packages = append(result.packages, installed)
	}
	return result
}

func uvFiles(entry object, name string) ([]facts.Hash, bool) {
	files := tables(entry["wheels"])
	if sdist, found := entry["sdist"]; found {
		table, _ := sdist.(object)
		files = append(files, table)
	}
	var hashes []facts.Hash
	for _, file := range files {
		address, err := url.Parse(text(file, urlField))
		digest, hasDigest := strings.CutPrefix(text(file, hashField), sha256Prefix)
		if err != nil || address.Scheme != "https" || address.Host != pythonFilesHost || !hasDigest || !hexHash.MatchString(digest) ||
			len(unknownFields(file, uvFileFields)) > 0 || !isPythonFileOf(path.Base(address.Path), name, text(entry, versionField)) {
			return nil, false
		}
		hashes = append(hashes, facts.Hash{Value: digest})
	}
	return hashes, true
}

func isPythonFileOf(file, name, release string) bool {
	match := pythonFile.FindStringSubmatch(file)
	return match != nil && normalizePython(match[1]) == normalizePython(name) && match[2] == release
}

func uvReferences(entry object, packages []object) (references map[string][]string, fixed string) {
	references = map[string][]string{}
	lists := map[string][]object{dependenciesField: tables(entry[dependenciesField])}
	for _, group := range uvGroupFields {
		groups, _ := entry[group].(object)
		for name, list := range groups {
			lists[group+slotSeparator+name] = tables(list)
		}
	}
	remaining := map[string]any{"markers": entry["resolution-markers"]}
	for list, dependencies := range lists {
		var kept []object
		for _, dependency := range dependencies {
			name := text(dependency, nameField)
			release := text(dependency, versionField)
			if release == "" {
				release = soleVersion(packages, name)
			}
			if release != "" && !slices.Contains(references[name], release) {
				references[name] = append(references[name], release)
				slices.Sort(references[name])
			}
			rest := maps.Clone(dependency)
			delete(rest, versionField)
			kept = append(kept, rest)
		}
		if len(kept) > 0 {
			remaining[list] = kept
		}
	}
	return references, canonical(remaining)
}

// addUVRoots reads what the repository's own package asks for and returns everything else about it.
func (l *lock) addUVRoots(local string, metadata object) string {
	remaining := maps.Clone(metadata)
	read := func(slot string, list any) {
		for _, requirement := range tables(list) {
			constraint := text(requirement, specifierField)
			rest := maps.Clone(requirement)
			delete(rest, specifierField)
			name := text(requirement, nameField)
			l.direct[name] = true
			l.roots[local+slotSeparator+slot+slotSeparator+canonical(rest)] = root{name: name, constraint: constraint}
		}
	}
	for _, field := range uvRequirementLists {
		delete(remaining, field)
		if groups, isGroups := metadata[field].(object); isGroups {
			for group, list := range groups {
				read(field+slotSeparator+group, list)
			}
			continue
		}
		read(field, metadata[field])
	}
	return canonical(remaining)
}

func parsePoetryLock(content []byte) lock {
	result := newLock(facts.PyPI)
	document, packages, ok := decodeTOML(&result, content)
	if !ok {
		return result
	}
	if metadata, isTable := document[metadataField].(object); isTable {
		remaining := maps.Clone(metadata)
		if hexHash.MatchString(text(metadata, contentHashField)) {
			delete(remaining, contentHashField)
		}
		result.rest[metadataField] = canonical(remaining)
	}
	for _, entry := range packages {
		name, release := text(entry, nameField), text(entry, versionField)
		var hashes []facts.Hash
		valid := name != "" && release != "" && len(unknownFields(entry, poetryNotedFields, poetryFixedFields, []string{nameField, versionField, "files"})) == 0
		for _, file := range tables(entry["files"]) {
			digest, hasDigest := strings.CutPrefix(text(file, hashField), sha256Prefix)
			valid = valid && hasDigest && hexHash.MatchString(digest) && isPythonFileOf(text(file, fileField), name, release) && len(unknownFields(file, []string{fileField, hashField})) == 0
			hashes = append(hashes, facts.Hash{Value: digest})
		}
		if !valid {
			result.problem("%s: %s", name, canonical(entry))
			continue
		}
		result.packages = append(result.packages, lockedPackage{name: normalizePython(name), version: release, hashes: hashes, fixed: canonical(only(entry, poetryFixedFields))})
	}
	return result
}
