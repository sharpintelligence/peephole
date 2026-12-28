package change

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	actionVersionMark = "@"
	versionLetter     = "v"
)

// toolVersion is all that the value of an input may be: three numbers, with or
// without a v, none with a zero in front. A suffix, a range or a word could
// mean a release that no check can name, and a version with a number such as
// 05 has no line of releases, so nothing would look for a newer one.
var toolVersion = regexp.MustCompile(`^v?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}$`)

// ToolInput says that the input Input of the action Action names a release of
// Repository on GitHub, whose tags follow ReleaseTag. Action and Input are in
// lower case. The list comes from the operator and never from a pull request.
type ToolInput struct {
	Action           string
	Input            string
	Repository       string
	ReleaseTag       string
	AdvisoryPackages []facts.AdvisoryPackage
}

// movedTools finds the inputs of one step that name the version of a tool and
// went from one version to another. An input that changed in any other way is
// left to the comparison of the two texts, with a line that says why.
func movedTools(tools []ToolInput, from, to place, oldLines, nextLines []string) (pins []pin, problems []string) {
	given, taken := from.owner[withKey], to.owner[withKey]
	if from.ofJob || to.ofJob || given == nil || taken == nil || given.Kind != yaml.MappingNode || taken.Kind != yaml.MappingNode {
		return nil, nil
	}
	action, _, _ := strings.Cut(to.value.Value, actionVersionMark)
	for index := 0; index < len(taken.Content); index += 2 {
		key, next := taken.Content[index], taken.Content[index+1]
		listed := slices.IndexFunc(tools, func(tool ToolInput) bool {
			return tool.Action == strings.ToLower(action) && tool.Input == strings.ToLower(key.Value)
		})
		if listed < 0 {
			continue
		}
		var old *yaml.Node
		if index < len(given.Content) && given.Content[index].Value == key.Value {
			old = given.Content[index+1]
		}
		if old != nil && lineOf(old, oldLines) == lineOf(next, nextLines) {
			continue
		}
		if problem := toolProblem(from, to, key.Value, old, next); problem != "" {
			problems = append(problems, fmt.Sprintf("line %d: %s", next.Line, problem))
			continue
		}
		tool := tools[listed]
		pins = append(pins, pin{
			datasource: facts.GitHubReleases, name: tool.Repository, edits: []edit{replacing(old, next)},
			before: reference{version: old.Value}, after: reference{version: next.Value},
			use:  &facts.ActionUse{Line: next.Line},
			tool: &facts.ToolInput{Action: tool.Action, Input: tool.Input, ReleaseTag: tool.ReleaseTag, AdvisoryPackages: tool.AdvisoryPackages},
		})
	}
	return pins, problems
}

// toolProblem says why an input that names the version of a tool is not read
// as an update of that tool. Old is the value at the same place of the inputs
// before, and nil if the name of another input stands there.
func toolProblem(from, to place, input string, old, next *yaml.Node) string {
	before, after := pinnedAction.FindStringSubmatch(from.value.Value), pinnedAction.FindStringSubmatch(to.value.Value)
	switch {
	case old == nil || len(from.owner[withKey].Content) != len(to.owner[withKey].Content):
		return fmt.Sprintf("the inputs around %s are not the same as before, so its old value is not known", input)
	case before == nil || after == nil:
		return input + " goes to an action that is not named by its full commit hash before and after"
	case before[1] != after[1]:
		return fmt.Sprintf("%s went to %s before and goes to %s now", input, before[1], after[1])
	case sameInputTwice(from.owner[withKey], input) || sameInputTwice(to.owner[withKey], input):
		return fmt.Sprintf("the step sets %s twice in different letters", input)
	}
	for _, value := range []*yaml.Node{old, next} {
		if value.Kind != yaml.ScalarNode || !slices.Contains([]yaml.Style{0, yaml.SingleQuotedStyle, yaml.DoubleQuotedStyle}, value.Style) || !toolVersion.MatchString(value.Value) {
			return fmt.Sprintf("the value of %s is not one full version of three numbers before and after", input)
		}
	}
	switch {
	case old.Style != next.Style:
		return fmt.Sprintf("the value of %s is quoted in another way than before", input)
	case strings.HasPrefix(old.Value, versionLetter) != strings.HasPrefix(next.Value, versionLetter):
		return fmt.Sprintf("the value of %s has a v on one side only", input)
	case old.Value == next.Value:
		return fmt.Sprintf("the line of %s changed and its version did not", input)
	}
	for key := range to.owner {
		if !slices.Contains(stepKeys, key) {
			return fmt.Sprintf("%s is used with %q, which peephole does not know", after[1], key)
		}
	}
	return ""
}

func sameInputTwice(inputs *yaml.Node, input string) bool {
	count := 0
	for index := 0; index < len(inputs.Content); index += 2 {
		if strings.EqualFold(inputs.Content[index].Value, input) {
			count++
		}
	}
	return count > 1
}

// OneTargetForATool takes back every update of a tool that the change moves in
// more than one way: to two versions, from two versions, through two different
// inputs, under two names of mise.toml, or through two arguments or two
// Dockerfiles. Each of them would be asked about alone, and one answer would be
// taken for all. Their lines then need a person, or their files where no line
// of a workflow is known. One input, mise.toml and one argument, or two of the
// three, that move a tool between the same two versions are one way, and become
// one update with the evidence of each. Unexpected lines stay on the list, and
// any of them needs a person whether updates are joined or not.
func OneTargetForATool(updates []facts.Update, unexpected []facts.Line) ([]facts.Update, []facts.Line) {
	moves := map[string][]facts.Update{}
	for _, update := range updates {
		if update.Datasource == facts.GitHubReleases {
			name := update.Datasource.Canonical(update.Package)
			moves[name] = append(moves[name], update)
		}
	}
	joined := map[string]facts.Update{}
	for name, found := range moves {
		if one, same := sameTarget(found); same {
			joined[name] = one
		}
	}
	var kept []facts.Update
	placed := map[string]bool{}
	for _, update := range updates {
		name := update.Datasource.Canonical(update.Package)
		if update.Datasource != facts.GitHubReleases || len(moves[name]) == 1 {
			kept = append(kept, update)
			continue
		}
		if one, same := joined[name]; same {
			if !placed[name] {
				kept = append(kept, one)
			}
			placed[name] = true
			continue
		}
		for _, file := range update.Files {
			if slices.ContainsFunc(update.Uses, func(use facts.ActionUse) bool { return use.Path == file }) {
				continue
			}
			unexpected = append(unexpected, facts.Line{Path: file, Text: fmt.Sprintf(
				"%s goes from %s to %s here, and this change moves it in another way elsewhere", update.Package, update.OldVersion, update.NewVersion)})
		}
		for _, use := range update.Uses {
			unexpected = append(unexpected, facts.Line{Path: use.Path, Text: fmt.Sprintf(
				"(line %d) %s goes from %s to %s here, and this change moves it in another way elsewhere", use.Line, update.Package, update.OldVersion, update.NewVersion)})
		}
	}
	return kept, unexpected
}

// sameTarget joins updates that move a tool in different kinds of place: an
// input, an argument of a Dockerfile and mise.toml. Everything that they say
// about the tool must be the same, apart from a v in front of the versions, so
// that nothing has to be chosen. The versions are written without it, as in
// mise.toml and in the Dockerfile: they do not depend on how a workflow writes
// them.
func sameTarget(moves []facts.Update) (facts.Update, bool) {
	if len(moves) < 2 || slices.ContainsFunc(moves, func(move facts.Update) bool { return move.Tool == nil }) {
		return facts.Update{}, false
	}
	moves = slices.SortedStableFunc(slices.Values(moves), func(first, second facts.Update) int { return placeOrder(first) - placeOrder(second) })
	one := moves[0]
	tool := *one.Tool
	one.OldVersion, one.NewVersion = facts.ToolVersion(one.OldVersion), facts.ToolVersion(one.NewVersion)
	one.Files, one.Uses, one.LockedArtifacts = slices.Clone(one.Files), slices.Clone(one.Uses), slices.Clone(one.LockedArtifacts)
	for _, move := range moves[1:] {
		if !sayTheSame(moves[0], move) || tool.Passed() && move.Tool.Passed() || tool.Built() && move.Tool.Built() || tool.Managed() && move.Tool.Managed() {
			return facts.Update{}, false
		}
		if move.Tool.Passed() {
			tool.Action, tool.Input = move.Tool.Action, move.Tool.Input
		}
		if move.Tool.Built() {
			tool.Argument = move.Tool.Argument
		}
		if move.Tool.Managed() {
			tool.Manager, tool.Name = move.Tool.Manager, move.Tool.Name
		}
		one.Files = append(one.Files, move.Files...)
		one.Uses = append(one.Uses, move.Uses...)
		one.LockedArtifacts = append(one.LockedArtifacts, move.LockedArtifacts...)
	}
	one.Tool = &tool
	return one, true
}

// placeOrder puts the workflow first, then the Dockerfile, then mise.toml.
func placeOrder(update facts.Update) int {
	switch {
	case update.Tool.Passed():
		return 0
	case update.Tool.Built():
		return 1
	default:
		return 2
	}
}

func sayTheSame(first, second facts.Update) bool {
	return first.Package == second.Package && first.Registry == second.Registry && first.Kind == second.Kind &&
		facts.ToolVersion(first.OldVersion) == facts.ToolVersion(second.OldVersion) &&
		facts.ToolVersion(first.NewVersion) == facts.ToolVersion(second.NewVersion) &&
		first.OldDigest == second.OldDigest && first.NewDigest == second.NewDigest &&
		first.Tool.ReleaseTag == second.Tool.ReleaseTag && slices.Equal(first.Tool.AdvisoryPackages, second.Tool.AdvisoryPackages)
}
