package change

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	goModuleFile = "go.mod"
	goSumFile    = "go.sum"
	goModuleHash = "module"
	goFileHash   = "go.mod"
	requireVerb  = "require"
	indirectNote = "// indirect"
)

var (
	goSumLine    = regexp.MustCompile(`^(\S+) (v[^\s/]+)(/go\.mod)? (h1:[A-Za-z0-9+/]{43}=)$`)
	goRequired   = regexp.MustCompile(`^(\S+) (v\d\S*)$`)
	goWhitespace = regexp.MustCompile(`\s+`)
)

func isGoFile(filePath string) bool {
	base := path.Base(filePath)
	return base == goModuleFile || base == goSumFile
}

type goRequirement struct {
	version  string
	indirect bool
}

type goDefinition struct {
	required map[string]goRequirement
	other    []string
}

type goSums struct {
	hashes map[string][]facts.Hash
	other  []string
}

// readGoModule compares go.mod, which says exactly what is used, with go.sum
// of the same directory, which says what content that must have.
func readGoModule(file File, files []File) (found findings, read bool) {
	if !NeedsContent(file) || !isGoFile(file.Path) || len(file.Before) == 0 || len(file.After) == 0 {
		return findings{}, false
	}
	directory := path.Dir(file.Path)
	if path.Base(file.Path) == goModuleFile {
		var installed goSums
		if sums, found := fileIn(files, path.Join(directory, goSumFile)); found {
			installed = parseGoSums(sums.After)
		}
		return compareGoDefinitions(file.Path, parseGoDefinition(file.Before), parseGoDefinition(file.After), installed), true
	}
	var before, after goDefinition
	if definition, found := fileIn(files, path.Join(directory, goModuleFile)); found {
		before, after = parseGoDefinition(definition.Before), parseGoDefinition(definition.After)
	}
	return compareGoSums(file.Path, parseGoSums(file.Before), parseGoSums(file.After), before, after), true
}

func fileIn(files []File, wanted string) (File, bool) {
	index := slices.IndexFunc(files, func(file File) bool { return path.Clean(file.Path) == wanted && len(file.After) > 0 })
	if index < 0 {
		return File{}, false
	}
	return files[index], true
}

func parseGoDefinition(content []byte) goDefinition {
	definition := goDefinition{required: map[string]goRequirement{}}
	verb := ""
	for raw := range strings.SplitSeq(string(content), "\n") {
		indirect := strings.HasSuffix(strings.TrimSpace(raw), indirectNote)
		statement, _, _ := strings.Cut(raw, "//")
		statement = strings.TrimSpace(goWhitespace.ReplaceAllString(statement, " "))
		switch {
		case statement == "":
			continue
		case verb != "" && statement == ")":
			verb = ""
			continue
		case verb == "" && strings.HasSuffix(statement, " ("):
			verb = strings.TrimSuffix(statement, " (")
			continue
		case verb != "":
			statement = verb + " " + statement
		}
		match := goRequired.FindStringSubmatch(strings.TrimPrefix(statement, requireVerb+" "))
		if !strings.HasPrefix(statement, requireVerb+" ") || match == nil || definition.required[match[1]].version != "" {
			definition.other = append(definition.other, statement)
			continue
		}
		definition.required[match[1]] = goRequirement{version: match[2], indirect: indirect}
	}
	return definition
}

func parseGoSums(content []byte) goSums {
	sums := goSums{hashes: map[string][]facts.Hash{}}
	for text := range strings.SplitSeq(strings.TrimSuffix(string(content), "\n"), "\n") {
		match := goSumLine.FindStringSubmatch(text)
		if match == nil {
			sums.other = append(sums.other, text)
			continue
		}
		label := goModuleHash
		if match[3] != "" {
			label = goFileHash
		}
		key, hash := match[1]+" "+match[2], facts.Hash{Label: label, Value: match[4]}
		if !slices.Contains(sums.hashes[key], hash) {
			sums.hashes[key] = append(sums.hashes[key], hash)
		}
	}
	for _, hashes := range sums.hashes {
		slices.SortFunc(hashes, func(first, second facts.Hash) int {
			return strings.Compare(first.Label+first.Value, second.Label+second.Value)
		})
	}
	return sums
}

func compareGoDefinitions(filePath string, before, after goDefinition, sums goSums) findings {
	c := comparison{path: filePath}
	c.compareTexts(before.other, after.other)
	for _, module := range slices.Sorted(maps.Keys(union(before.required, after.required))) {
		old, existed := before.required[module]
		next, exists := after.required[module]
		switch {
		case !exists && old.indirect:
			c.removed = append(c.removed, module+" "+old.version+" in "+filePath)
			continue
		case !exists:
			c.unexpected = append(c.unexpected, "removed: "+module+" "+old.version)
			continue
		case existed && old.version == next.version:
			if old.indirect != next.indirect {
				c.unexpected = append(c.unexpected, module+" "+next.version+" became direct or indirect")
			}
			continue
		}
		entry := move{
			subject: subject{datasource: facts.Go, name: module}, path: filePath, indirect: next.indirect && (!existed || old.indirect),
			after: pin{version: next.version, hashes: sums.hashes[module+" "+next.version]},
		}
		if !hasLabel(entry.after.hashes, goFileHash) || !entry.indirect && !hasLabel(entry.after.hashes, goModuleHash) {
			entry.after.hashes = nil
		}
		if existed {
			entry.before = &pin{version: old.version}
		}
		c.moves = append(c.moves, entry)
	}
	return c.findings
}

func hasLabel(hashes []facts.Hash, label string) bool {
	return slices.ContainsFunc(hashes, func(hash facts.Hash) bool { return hash.Label == label })
}

// compareGoSums records content. For a version go.mod just moved to, that is
// the same update again. A version go.mod does not name is only part of the
// module graph, but its content must still be genuine.
func compareGoSums(filePath string, before, after goSums, oldDefinition, newDefinition goDefinition) findings {
	c := comparison{path: filePath}
	c.compareTexts(before.other, after.other)
	for _, key := range slices.Sorted(maps.Keys(union(before.hashes, after.hashes))) {
		module, release, _ := strings.Cut(key, " ")
		known, fresh := before.hashes[key], after.hashes[key]
		old, existed := oldDefinition.required[module]
		next := newDefinition.required[module]
		used := next.version == release
		switch {
		case slices.Equal(known, fresh):
			continue
		case used && slices.ContainsFunc(known, func(hash facts.Hash) bool { return !slices.Contains(fresh, hash) }):
			c.unexpected = append(c.unexpected, "removed: sums of "+key)
			continue
		case len(fresh) == 0:
			c.removed = append(c.removed, key+" in "+filePath)
			continue
		}
		entry := move{
			subject: subject{datasource: facts.Go, name: module}, path: filePath, indirect: len(newDefinition.required) > 0 && !used,
			after: pin{version: release, hashes: fresh},
		}
		switch {
		case used && old.version != release:
			entry.indirect = next.indirect && (!existed || old.indirect)
			if existed {
				entry.before = &pin{version: old.version}
			}
		case len(known) > 0:
			entry.before = &pin{version: release}
		}
		c.moves = append(c.moves, entry)
	}
	return c.findings
}
