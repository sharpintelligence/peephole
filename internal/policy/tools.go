package policy

import (
	"cmp"
	"path"
	"regexp"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

var (
	toolAction    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$`)
	toolInputName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	exactTag      = regexp.MustCompile(`^[A-Za-z0-9._/@+-]*\{version\}[A-Za-z0-9._/@+-]*$`)
)

// ToolInput says that an input of an action names a release of a repository on
// GitHub: the version of a tool that the action installs. The operator writes
// it, because it decides which repository is asked about a line of a workflow.
// Nothing in a pull request can add to it. ReleaseTag says where the version is
// in a release tag of the repository, and is v{version} when it is left out.
// {version} stands for the value of the input without a v in front.
type ToolInput struct {
	Action     string `yaml:"action" json:"action"`
	Input      string `yaml:"input" json:"input"`
	Repository string `yaml:"repository" json:"repository"`
	ReleaseTag string `yaml:"release_tag" json:"release_tag"`
}

// normal returns the entry as it is compared: names of actions and inputs do
// not differ by case, and a pattern that is left out is the default.
func (t ToolInput) normal() ToolInput {
	return ToolInput{
		Action: strings.ToLower(t.Action), Input: strings.ToLower(t.Input), Repository: t.Repository,
		ReleaseTag: cmp.Or(t.ReleaseTag, facts.DefaultToolTag),
	}
}

// Tools returns the inputs that name the version of a tool, with the names of
// actions and inputs in lower case and every pattern written out.
func (p *Policy) Tools() []ToolInput {
	var tools []ToolInput
	for _, tool := range p.ToolInputs {
		tools = append(tools, tool.normal())
	}
	return tools
}

// ToolSource returns where the releases of a tool are published, in the form
// in which release notes are looked for.
func (p *Policy) ToolSource(repository string) (ReleaseSource, bool) {
	for _, tool := range p.Tools() {
		if facts.GitHubReleases.SamePackage(tool.Repository, repository) {
			return ReleaseSource{Image: tool.Repository, Repository: tool.Repository, ReleaseTag: tool.ReleaseTag}, true
		}
	}
	return ReleaseSource{}, false
}

// oneExactTag reports whether a pattern gives one tag for one version.
func oneExactTag(pattern string) bool {
	return exactTag.MatchString(pattern) && strings.Count(pattern, versionMark) == 1
}

func (p *Policy) toolInputProblems(found *problemList) {
	places, patterns := map[string]bool{}, map[string]string{}
	for _, tool := range p.Tools() {
		place := tool.Input + " of " + tool.Action
		if !toolAction.MatchString(tool.Action) || path.Clean(tool.Action) != tool.Action {
			found.add("tool_inputs: action %q must be the full name of an action, such as sigstore/cosign-installer, without a version and without a pattern", tool.Action)
		}
		if !toolInputName.MatchString(tool.Input) {
			found.add("tool_inputs of %s: input %q must be the name of one input", tool.Action, tool.Input)
		}
		if places[place] {
			found.add("tool_inputs: %s is listed twice", place)
		}
		places[place] = true
		if !github.ValidRepository(tool.Repository) {
			found.add("tool_inputs of %s: repository %q is not owner/name", tool.Action, tool.Repository)
		}
		if !oneExactTag(tool.ReleaseTag) {
			found.add("tool_inputs of %s: release_tag needs {version} once and nothing that stands for more than one tag", tool.Action)
		}
		repository := facts.GitHubReleases.Canonical(tool.Repository)
		if known, listed := patterns[repository]; listed && known != tool.ReleaseTag {
			found.add("tool_inputs: %s has two different release_tag", repository)
		}
		patterns[repository] = tool.ReleaseTag
	}
}
