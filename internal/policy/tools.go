package policy

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

var (
	toolAction     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$`)
	toolInputName  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	packageName    = regexp.MustCompile(`^@?[A-Za-z0-9._~/:+-]+$`)
	toolTagPattern = regexp.MustCompile(`^[A-Za-z0-9._/@+-]*\{version\}[A-Za-z0-9._/@+-]*$`)
)

// advisoryEcosystems are those that GitHub's global advisory database can be
// searched for. It refuses every other one.
var advisoryEcosystems = []string{"actions", "composer", "erlang", "go", "maven", "npm", "nuget", "other", "pip", "pub", "rubygems", "rust", "swift"}

// ToolInput says that an input of an action names a release of a repository on
// GitHub: the version of a tool that the action installs. The operator writes
// it, because it decides which repository is asked about a line of a workflow.
// Nothing in a pull request can add to it. ReleaseTag says where the version is
// in a release tag of the repository, and is v{version} when it is left out.
// {version} stands for the value of the input without a v in front.
// AdvisoryPackages are the names under which GitHub's global advisory database
// has the tool. Without one, only the advisories of the repository count.
type ToolInput struct {
	Action           string                  `yaml:"action" json:"action"`
	Input            string                  `yaml:"input" json:"input"`
	Repository       string                  `yaml:"repository" json:"repository"`
	ReleaseTag       string                  `yaml:"release_tag" json:"release_tag"`
	AdvisoryPackages []facts.AdvisoryPackage `yaml:"advisory_packages" json:"advisory_packages,omitempty"`
}

// normal returns the entry as it is compared: names of actions and inputs do
// not differ by case, a pattern that is left out is the default, and the order
// of the packages means nothing.
func (t ToolInput) normal() ToolInput {
	return ToolInput{
		Action: strings.ToLower(t.Action), Input: strings.ToLower(t.Input), Repository: t.Repository,
		ReleaseTag: cmp.Or(t.ReleaseTag, facts.DefaultToolTag),
		AdvisoryPackages: slices.SortedFunc(slices.Values(t.AdvisoryPackages), func(first, second facts.AdvisoryPackage) int {
			return strings.Compare(first.String(), second.String())
		}),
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

func (p *Policy) toolInputProblems(found *problemList) {
	places, known := map[string]bool{}, map[string]ToolInput{}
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
		if !toolTagPattern.MatchString(tool.ReleaseTag) || strings.Count(tool.ReleaseTag, versionMark) != 1 {
			found.add("tool_inputs of %s: release_tag needs {version} once and nothing that stands for more than one tag", tool.Action)
		}
		repository := facts.GitHubReleases.Canonical(tool.Repository)
		if other, listed := known[repository]; listed {
			if other.ReleaseTag != tool.ReleaseTag {
				found.add("tool_inputs: %s has two different release_tag", repository)
			}
			if !slices.Equal(other.AdvisoryPackages, tool.AdvisoryPackages) {
				found.add("tool_inputs: %s has two different advisory_packages, and every entry of a repository needs the same ones", repository)
			}
		}
		known[repository] = tool
		tool.packageProblems(found)
	}
}

func (t ToolInput) packageProblems(found *problemList) {
	names := map[string]bool{}
	for _, entry := range t.AdvisoryPackages {
		if !slices.Contains(advisoryEcosystems, entry.Ecosystem) {
			found.add("tool_inputs of %s: ecosystem %q of advisory_packages must be one of %s", t.Action, entry.Ecosystem, strings.Join(advisoryEcosystems, ", "))
		}
		if !packageName.MatchString(entry.Name) {
			found.add("tool_inputs of %s: name %q of advisory_packages must be the full name of one package, without a version and without a pattern", t.Action, entry.Name)
		}
		if name := strings.ToLower(entry.String()); names[name] {
			found.add("tool_inputs of %s: advisory_packages lists %s twice", t.Action, entry)
		} else {
			names[name] = true
		}
	}
}
