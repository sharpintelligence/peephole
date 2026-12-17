// Package change works out which container images and charts a pull request
// moves from which version to which, and whether it changes anything else.
//
// It reads YAML files and Dockerfiles, both versions in full. A file is
// explained only if putting the recorded pins into the old text gives the new
// text exactly. Everything else needs a person.
package change

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	statusModified = "modified"
	lineBreak      = "\n"
)

// File is one changed file. Before and After hold the whole content of the
// files NeedsContent asks for.
type File struct {
	Path   string
	Status string
	Patch  string
	Before []byte
	After  []byte
}

// Result is what the change says.
type Result struct {
	Updates     []facts.Update
	Unexpected  []facts.Line
	SecretFiles []string
	Incomplete  []string
}

type reader func(before, after []byte) (pins []pin, problem string)

// pin is one image or chart going from one version to another, with the
// places in the old text that change for it.
type pin struct {
	datasource facts.Datasource
	registry   string
	name       string
	before     reference
	after      reference
	edits      []edit
}

type reference struct {
	version string
	digest  string
}

// edit replaces text at a position. Line and column count from zero, the column in characters.
type edit struct {
	line   int
	column int
	before string
	after  string
}

var (
	dockerfileName = regexp.MustCompile(`^(?:(?:Dockerfile|Containerfile)(?:\..+)?|.+\.Dockerfile)$`)
	secretMarker   = regexp.MustCompile(`(?m)ENC\[[A-Z0-9_]+,|\$ANSIBLE_VAULT;|-----BEGIN [A-Z ]+-----|^[+ -]?\s*"?sops"?:\s*\{?\s*$|kind:\s*["']?(?:Sealed)?Secret["']?\s*$|AGE-SECRET-KEY-`)
)

func readerFor(file File) (reader, bool) {
	switch base := path.Base(file.Path); {
	case file.Status != statusModified:
		return nil, false
	case path.Ext(base) == ".yaml", path.Ext(base) == ".yml":
		return readYAML, true
	case dockerfileName.MatchString(base):
		return readDockerfile, true
	default:
		return nil, false
	}
}

// NeedsContent reports whether peephole can read a file, for which it needs the whole content.
func NeedsContent(file File) bool {
	_, readable := readerFor(file)
	return readable
}

// Analyze reads every changed file. Files whose content is missing are reported in Incomplete.
func Analyze(files []File) Result {
	var result Result
	for _, file := range files {
		if slices.ContainsFunc([][]byte{[]byte(file.Patch), file.Before, file.After}, secretMarker.Match) {
			result.SecretFiles = append(result.SecretFiles, file.Path)
		}
		read, readable := readerFor(file)
		switch {
		case !readable:
			result.Unexpected = append(result.Unexpected, facts.Line{Path: file.Path, Text: fmt.Sprintf("(file %s) peephole does not read changes like this", file.Status)})
			continue
		case len(file.Before) == 0 || len(file.After) == 0:
			result.Incomplete = append(result.Incomplete, "content of "+file.Path)
			continue
		}
		if bytes.Equal(file.Before, file.After) {
			result.Unexpected = append(result.Unexpected, facts.Line{Path: file.Path, Text: "(file mode) the file changed but its content did not"})
			continue
		}
		pins, problem := read(file.Before, file.After)
		if problem != "" {
			result.Unexpected = append(result.Unexpected, facts.Line{Path: file.Path, Text: problem})
		}
		for _, text := range unexplained(file, pins) {
			result.Unexpected = append(result.Unexpected, facts.Line{Path: file.Path, Text: text})
		}
		for _, found := range pins {
			result.Updates = addUpdate(result.Updates, found.update(file.Path))
		}
	}
	slices.SortFunc(result.Updates, func(first, second facts.Update) int { return strings.Compare(sortKey(first), sortKey(second)) })
	return result
}

// unexplained puts the pins into the old text and returns every line that still differs from the new one.
func unexplained(file File, pins []pin) []string {
	expected, possible := substitute(string(file.Before), pins)
	if possible && expected == string(file.After) {
		return nil
	}
	if !possible {
		return []string{"a pin is not written plainly in the file"}
	}
	want, got := strings.Split(expected, lineBreak), strings.Split(string(file.After), lineBreak)
	if len(want) != len(got) {
		return []string{"lines were added or removed"}
	}
	var lines []string
	for index, text := range got {
		if text != want[index] {
			lines = append(lines, text)
		}
	}
	return lines
}

func substitute(text string, pins []pin) (result string, possible bool) {
	lines := strings.Split(text, lineBreak)
	var edits []edit
	for _, found := range pins {
		edits = append(edits, found.edits...)
	}
	slices.SortFunc(edits, func(first, second edit) int { return second.column - first.column })
	for _, change := range edits {
		if change.line >= len(lines) {
			return "", false
		}
		characters := []rune(lines[change.line])
		if change.column > len(characters) {
			return "", false
		}
		head, tail := string(characters[:change.column]), string(characters[change.column:])
		rest, found := strings.CutPrefix(tail, change.before)
		if !found {
			return "", false
		}
		lines[change.line] = head + change.after + rest
	}
	return strings.Join(lines, lineBreak), true
}

func (p pin) update(filePath string) facts.Update {
	return facts.Update{
		Datasource: p.datasource, Package: p.name, Registry: p.registry,
		OldVersion: p.before.version, NewVersion: p.after.version, OldDigest: p.before.digest, NewDigest: p.after.digest,
		Kind: version.Classify(p.before.version, p.after.version), Files: []string{filePath},
	}
}

func addUpdate(updates []facts.Update, next facts.Update) []facts.Update {
	index := slices.IndexFunc(updates, func(known facts.Update) bool { return sortKey(known) == sortKey(next) })
	if index < 0 {
		return append(updates, next)
	}
	if !slices.Contains(updates[index].Files, next.Files[0]) {
		updates[index].Files = append(updates[index].Files, next.Files[0])
	}
	return updates
}

func sortKey(update facts.Update) string {
	return strings.Join([]string{string(update.Datasource), update.Registry, update.Package, update.NewVersion, update.OldVersion, update.NewDigest, update.OldDigest}, "\x00")
}

func sameLineCount(before, after []byte) bool {
	return bytes.Count(before, []byte(lineBreak)) == bytes.Count(after, []byte(lineBreak))
}
