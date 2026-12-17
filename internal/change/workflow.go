package change

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	workflowDirectory = ".github/workflows"
	jobsKey           = "jobs"
	stepsKey          = "steps"
	usesKey           = "uses"
	withKey           = "with"
	idKey             = "id"
	localPrefix       = "./"
	dockerPrefix      = "docker://"
)

var (
	// Any other key could give the step or job a meaning peephole does not know.
	stepKeys = []string{idKey, "if", "name", usesKey, withKey, "env", "continue-on-error", "timeout-minutes"}
	jobKeys  = []string{"name", usesKey, withKey, "secrets", "needs", "if", "permissions", "strategy", "concurrency"}

	pinnedAction     = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)@([0-9a-f]{40})$`)
	reusableWorkflow = regexp.MustCompile(`^[^/]+/[^/]+/\.github/workflows/[^/]+\.ya?ml$`)
	versionComment   = regexp.MustCompile(`^( +# *)(\S+)$`)
	fullVersion      = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-.+][0-9A-Za-z.+-]+)?$`)
)

// IsWorkflow reports whether GitHub runs a file as a workflow.
func IsWorkflow(filePath string) bool {
	extension := path.Ext(filePath)
	return path.Dir(filePath) == workflowDirectory && (extension == ".yml" || extension == ".yaml")
}

// place is one "uses" of a workflow, with the step or job it belongs to. Scope
// is where the outputs of the step or job can be read.
type place struct {
	value   *yaml.Node
	owner   map[string]*yaml.Node
	ofJob   bool
	outputs *regexp.Regexp
	scope   *yaml.Node
}

// readWorkflow finds actions and reusable workflows that moved from one
// commit to another, together with the version in the comment behind it. It
// looks only where GitHub reads "uses".
func readWorkflow(before, after []byte) (pins []pin, problems []string) {
	old, oldOK := workflowPlaces(before)
	next, nextOK := workflowPlaces(after)
	if !oldOK || !nextOK {
		return nil, []string{"the file is not a workflow that peephole reads: it must be one valid YAML document with jobs, without anchors, aliases, merge keys and repeated keys"}
	}
	oldLines, nextLines := strings.Split(string(before), lineBreak), strings.Split(string(after), lineBreak)
	for index := range min(len(old), len(next)) {
		from, to := old[index], next[index]
		if lineOf(from.value, oldLines) == lineOf(to.value, nextLines) {
			continue
		}
		found, problem := movedAction(from, to, oldLines, nextLines)
		if problem != "" {
			problems = append(problems, problem)
			continue
		}
		pins = append(pins, found)
	}
	return pins, problems
}

func workflowPlaces(content []byte) ([]place, bool) {
	documents, ok := parseYAML(content)
	if !ok || len(documents) != 1 || documents[0].Content[0].Kind != yaml.MappingNode {
		return nil, false
	}
	root := documents[0].Content[0]
	jobs := entries(root)[jobsKey]
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return nil, false
	}
	var places []place
	for index := 0; index < len(jobs.Content); index += 2 {
		name, job := jobs.Content[index].Value, jobs.Content[index+1]
		if job.Kind != yaml.MappingNode {
			return nil, false
		}
		values := entries(job)
		if uses := values[usesKey]; uses != nil {
			places = append(places, place{value: uses, owner: values, ofJob: true, scope: root, outputs: outputsOf("needs", name)})
		}
		steps := values[stepsKey]
		if steps == nil {
			continue
		}
		for _, step := range steps.Content {
			fields := map[string]*yaml.Node{}
			if step.Kind == yaml.MappingNode {
				fields = entries(step)
			}
			if uses := fields[usesKey]; uses != nil {
				places = append(places, place{value: uses, owner: fields, scope: job, outputs: outputsOf(stepsKey, text(fields, idKey))})
			}
		}
	}
	return places, true
}

func outputsOf(kind, name string) *regexp.Regexp {
	if name == "" {
		return nil
	}
	return regexp.MustCompile(`(?i)\b` + kind + `\.` + regexp.QuoteMeta(name) + `\.outputs\.([a-z0-9_-]+)`)
}

func movedAction(from, to place, oldLines, nextLines []string) (pin, string) {
	old, next := pinnedAction.FindStringSubmatch(from.value.Value), pinnedAction.FindStringSubmatch(to.value.Value)
	oldComment, nextComment := commentBehind(from.value, oldLines), commentBehind(to.value, nextLines)
	refuse := func(format string, values ...any) (pin, string) {
		return pin{}, fmt.Sprintf("line %d: ", to.value.Line) + fmt.Sprintf(format, values...)
	}
	for _, side := range []struct {
		value string
		match []string
	}{{from.value.Value, old}, {to.value.Value, next}} {
		if side.match == nil {
			return refuse("%s", notPinned(side.value))
		}
	}
	name := next[1]
	switch {
	case old[1] != name:
		return refuse("%s is used instead of %s", name, old[1])
	case path.Clean(name) != name || reusableWorkflow.MatchString(name) != to.ofJob:
		return refuse("%s is not something that can be used here", name)
	case old[2] == next[2]:
		return refuse("the version comment of %s changed and its commit did not", name)
	case oldComment == nil || nextComment == nil:
		return refuse("%s has no comment that holds its version and nothing else", name)
	}
	for _, version := range []string{oldComment[2], nextComment[2]} {
		if !fullVersion.MatchString(version) {
			return refuse("%s is not a full version, and a tag like that may be moved by design", version)
		}
	}
	known := stepKeys
	if to.ofJob {
		known = jobKeys
	}
	for key := range to.owner {
		if !slices.Contains(known, key) {
			return refuse("%s is used with %q, which peephole does not know", name, key)
		}
	}
	value := replacing(from.value, to.value)
	comment := edit{line: value.line, column: commentColumn(from.value) + len(oldComment[1]), before: oldComment[2], after: nextComment[2]}
	return pin{
		datasource: facts.GitHubActions, name: name, edits: []edit{value, comment},
		before: reference{version: oldComment[2], digest: old[2]}, after: reference{version: nextComment[2], digest: next[2]},
		use: &facts.ActionUse{Line: to.value.Line, Inputs: inputsOf(to), Outputs: to.usedOutputs()},
	}, ""
}

func notPinned(value string) string {
	switch {
	case strings.HasPrefix(value, localPrefix):
		return value + " is a local action"
	case strings.HasPrefix(value, dockerPrefix):
		return value + " is an image that is used as an action"
	default:
		return value + " does not name an action by its full commit hash"
	}
}

// commentBehind returns the space with the mark and the text of the comment
// behind a value, or nil if anything else stands there.
func commentBehind(value *yaml.Node, lines []string) []string {
	characters := []rune(lineOf(value, lines))
	column := commentColumn(value)
	if column > len(characters) {
		return nil
	}
	return versionComment.FindStringSubmatch(string(characters[column:]))
}

// lineOf returns nothing for a line that only YAML counts as one.
func lineOf(value *yaml.Node, lines []string) string {
	if value.Line > len(lines) {
		return ""
	}
	return lines[value.Line-1]
}

func commentColumn(value *yaml.Node) int {
	start := replacing(value, value).column
	quotes := start - (value.Column - 1)
	return start + len([]rune(value.Value)) + quotes
}

func inputsOf(found place) []string {
	given := found.owner[withKey]
	if given == nil || given.Kind != yaml.MappingNode {
		return nil
	}
	var names []string
	for index := 0; index < len(given.Content); index += 2 {
		names = append(names, strings.ToLower(given.Content[index].Value))
	}
	slices.Sort(names)
	return names
}

func (p place) usedOutputs() []string {
	if p.outputs == nil {
		return nil
	}
	var names []string
	for _, match := range p.outputs.FindAllStringSubmatch(strings.Join(scalars(p.scope), lineBreak), -1) {
		names = append(names, strings.ToLower(match[1]))
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func scalars(node *yaml.Node) []string {
	if node.Kind == yaml.ScalarNode {
		return []string{node.Value}
	}
	var values []string
	for _, child := range node.Content {
		values = append(values, scalars(child)...)
	}
	return values
}
