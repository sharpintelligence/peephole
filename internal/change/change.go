// Package change works out which container images, charts and GitHub Actions a
// pull request moves from which version to which, and whether it changes anything else.
//
// It reads YAML files, workflows and Dockerfiles, both versions in full. A file is
// explained only if putting the recorded pins into the old text gives the new
// text exactly. Everything else needs a person.
package change

import (
	"bytes"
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

// File is one changed file. SHA is its new git object. For the files
// NeedsContent asks for, Before and After hold the whole content. Regular
// says that the path is a plain file on both sides, with the same mode, and
// not a link or a submodule. Previous is the path it was renamed or copied from.
// Workflow asks for the actions of a GitHub workflow; without it the file is
// YAML like any other. Tools are the inputs of actions that name the version
// of a tool, which are read in a workflow only. Arguments are the arguments
// that name one, which are read in a Dockerfile only.
type File struct {
	Path     string
	Previous string
	SHA      string
	Status   string
	Patch    string
	Regular  bool
	Mode     string
	Workflow bool
	Tools    []ToolInput
	Before   []byte
	After    []byte

	Arguments []ToolArgument
}

// Result is what the change says. Workflows are the workflow files whose
// actions were read.
type Result struct {
	Updates     []facts.Update
	Unexpected  []facts.Line
	SecretFiles []string
	Incomplete  []string
	Workflows   []string
}

// reader finds pins that moved. Problems explain to people why it found none.
type reader func(before, after []byte) (pins []pin, problems []string)

// pin is one image, chart, action or tool going from one version to another, with the
// places in the old text that change for it. Artifacts are the downloads of a tool.
type pin struct {
	datasource facts.Datasource
	registry   string
	name       string
	before     reference
	after      reference
	edits      []edit
	use        *facts.ActionUse
	tool       *facts.ToolInput
	artifacts  []facts.LockedArtifact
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

var secretMarker = regexp.MustCompile(`(?m)ENC\[[A-Z0-9_]+,|\$ANSIBLE_VAULT;|-----BEGIN [A-Z ]+-----|^[+ -]?\s*"?sops"?:\s*\{?\s*$|kind:\s*["']?(?:Sealed)?Secret["']?\s*$|AGE-SECRET-KEY-`)

func readerFor(file File) (reader, bool) {
	switch {
	case file.Status != statusModified:
		return nil, false
	case file.Workflow:
		return workflowReader(file.Tools), true
	case IsYAML(file.Path):
		return yamlReaderFor(path.Base(file.Path)), true
	case IsDockerfile(file.Path):
		return dockerfileReader(file.Arguments), true
	default:
		return nil, false
	}
}

// NeedsContent reports whether peephole can read a file, for which it needs the whole content.
func NeedsContent(file File) bool {
	_, readable := readerFor(file)
	return readable
}

// HoldsSecret reports whether the patch or the content of a file has the mark
// of an encrypted or private value.
func HoldsSecret(file File) bool {
	return slices.ContainsFunc([][]byte{[]byte(file.Patch), file.Before, file.After}, secretMarker.Match)
}

// whatHappened says what the diff of a file does not show.
func whatHappened(file File) string {
	text := file.Status
	if file.Previous != "" && file.Previous != file.Path {
		text += " from " + file.Previous
	}
	if file.Mode != "" {
		text += ", " + file.Mode
	}
	return text
}

// Analyze reads every changed file. Files whose content is missing are reported in Incomplete.
func Analyze(files []File) Result {
	var result Result
	for _, file := range files {
		if HoldsSecret(file) {
			result.SecretFiles = append(result.SecretFiles, file.Path)
		}
		read, readable := readerFor(file)
		switch {
		case !readable:
			result.Unexpected = append(result.Unexpected, facts.Line{Path: file.Path, Text: "(file " + whatHappened(file) + ") peephole does not read changes like this"})
			continue
		case !file.Regular:
			result.Unexpected = append(result.Unexpected, facts.Line{Path: file.Path, Text: "(file mode) it is a link or submodule, or its mode changed"})
			continue
		case len(file.Before) == 0 || len(file.After) == 0:
			result.Incomplete = append(result.Incomplete, "content of "+file.Path)
			continue
		}
		if bytes.Equal(file.Before, file.After) {
			result.Unexpected = append(result.Unexpected, facts.Line{Path: file.Path, Text: "(no difference) the file is listed as changed but its content is the same"})
			continue
		}
		if IsYAML(file.Path) && (!LinesAgree(file.Before) || !LinesAgree(file.After)) {
			result.Unexpected = append(result.Unexpected, facts.Line{Path: file.Path, Text: "(line breaks) it has characters that only YAML counts as line breaks"})
			continue
		}
		if file.Workflow {
			result.Workflows = append(result.Workflows, file.Path)
		}
		pins, problems := read(file.Before, file.After)
		for _, text := range append(problems, unexplained(file, pins)...) {
			result.Unexpected = append(result.Unexpected, facts.Line{Path: file.Path, Text: text})
		}
		for _, found := range pins {
			result.Updates = addUpdate(result.Updates, found.update(file.Path))
		}
	}
	result.Updates, result.Unexpected = OneTargetForATool(result.Updates, result.Unexpected)
	slices.SortFunc(result.Updates, func(first, second facts.Update) int { return strings.Compare(sortKey(first), sortKey(second)) })
	return result
}

// unexplained puts the pins into the old text and returns every line that
// still differs from the new one. This comparison alone decides whether a
// file is explained; the readers only have to find what they can.
func unexplained(file File, pins []pin) []string {
	want, got := strings.Split(substitute(string(file.Before), pins), lineBreak), strings.Split(string(file.After), lineBreak)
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

// substitute applies the edits. Where the old text does not stand where an
// edit expects it, the result is not the new text, which is all that matters.
func substitute(text string, pins []pin) string {
	lines := strings.Split(text, lineBreak)
	var edits []edit
	for _, found := range pins {
		edits = append(edits, found.edits...)
	}
	slices.SortFunc(edits, func(first, second edit) int { return second.column - first.column })
	for _, change := range edits {
		if change.line >= len(lines) {
			continue
		}
		characters := []rune(lines[change.line])
		column := min(change.column, len(characters))
		lines[change.line] = string(characters[:column]) + change.after + strings.TrimPrefix(string(characters[column:]), change.before)
	}
	return strings.Join(lines, lineBreak)
}

func (p pin) update(filePath string) facts.Update {
	update := facts.Update{
		Datasource: p.datasource, Package: p.name, Registry: p.registry,
		OldVersion: p.before.version, NewVersion: p.after.version, OldDigest: p.before.digest, NewDigest: p.after.digest,
		Kind: version.Classify(p.before.version, p.after.version), Files: []string{filePath},
	}
	if p.use != nil {
		use := *p.use
		use.Path = filePath
		update.Uses = []facts.ActionUse{use}
	}
	if p.tool != nil {
		tool := *p.tool
		update.Tool = &tool
	}
	for _, artifact := range p.artifacts {
		artifact.File = filePath
		update.LockedArtifacts = append(update.LockedArtifacts, artifact)
	}
	return update
}

func addUpdate(updates []facts.Update, next facts.Update) []facts.Update {
	index := slices.IndexFunc(updates, func(known facts.Update) bool { return sortKey(known) == sortKey(next) })
	if index < 0 {
		return append(updates, next)
	}
	if !slices.Contains(updates[index].Files, next.Files[0]) {
		updates[index].Files = append(updates[index].Files, next.Files[0])
	}
	updates[index].Uses = append(updates[index].Uses, next.Uses...)
	return updates
}

// sortKey tells updates apart. The version of a tool that comes through
// another input or stands in another Dockerfile is another update, so that two
// of them are never taken for one.
func sortKey(update facts.Update) string {
	parts := []string{string(update.Datasource), update.Registry, update.Package, update.NewVersion, update.OldVersion, update.NewDigest, update.OldDigest}
	if update.Tool != nil {
		parts = append(parts, update.Tool.Action, update.Tool.Input, update.Tool.Argument, update.Dockerfile())
	}
	return strings.Join(parts, "\x00")
}
