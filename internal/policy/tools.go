package policy

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/miselock"
)

var (
	toolAction    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$`)
	toolInputName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	packageName   = regexp.MustCompile(`^@?[A-Za-z0-9._~/:+-]+$`)
	argumentName  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	downloadHost  = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z](?:[a-z0-9-]*[a-z0-9])?$`)
	exactTag      = regexp.MustCompile(`^[A-Za-z0-9._/@+-]*\{version\}[A-Za-z0-9._/@+-]*$`)
)

const (
	inputList    = "tool_inputs"
	miseList     = "mise_tools"
	argumentList = "dockerfile_args"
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

// MiseTool says that a tool of a mise.toml file, by the name it has there, is
// released by a repository on GitHub. The operator writes it for the same
// reason as a ToolInput, and the other fields mean the same as there.
type MiseTool struct {
	Tool             string                  `yaml:"tool" json:"tool"`
	Repository       string                  `yaml:"repository" json:"repository"`
	ReleaseTag       string                  `yaml:"release_tag" json:"release_tag"`
	AdvisoryPackages []facts.AdvisoryPackage `yaml:"advisory_packages" json:"advisory_packages,omitempty"`
}

// DockerfileArg says that an argument of a Dockerfile, by the name it has on its
// ARG line, is the version of a tool that a repository on GitHub releases. The
// operator writes it for the same reason as a ToolInput, and the other fields
// mean the same as there. Hosts are those other than github.com from which a
// Dockerfile may download files of the tool. An approval then rests on the
// signatures of the project, so the configuration has to name each host and the
// keys of the project as well.
type DockerfileArg struct {
	Arg              string                  `yaml:"arg" json:"arg"`
	Repository       string                  `yaml:"repository" json:"repository"`
	ReleaseTag       string                  `yaml:"release_tag" json:"release_tag"`
	AdvisoryPackages []facts.AdvisoryPackage `yaml:"advisory_packages" json:"advisory_packages,omitempty"`
	Hosts            []string                `yaml:"hosts" json:"hosts,omitempty"`
}

// normal returns the entry as it is compared: names of actions and inputs do
// not differ by case, a pattern that is left out is the default, and the order
// of the packages means nothing.
func (t ToolInput) normal() ToolInput {
	return ToolInput{
		Action: strings.ToLower(t.Action), Input: strings.ToLower(t.Input), Repository: t.Repository,
		ReleaseTag: cmp.Or(t.ReleaseTag, facts.DefaultToolTag), AdvisoryPackages: inOrder(t.AdvisoryPackages),
	}
}

func (t MiseTool) normal() MiseTool {
	t.ReleaseTag, t.AdvisoryPackages = cmp.Or(t.ReleaseTag, facts.DefaultToolTag), inOrder(t.AdvisoryPackages)
	return t
}

func (a DockerfileArg) normal() DockerfileArg {
	a.ReleaseTag, a.AdvisoryPackages, a.Hosts = cmp.Or(a.ReleaseTag, facts.DefaultToolTag), inOrder(a.AdvisoryPackages), slices.Sorted(slices.Values(a.Hosts))
	return a
}

func inOrder(packages []facts.AdvisoryPackage) []facts.AdvisoryPackage {
	return slices.SortedFunc(slices.Values(packages), func(first, second facts.AdvisoryPackage) int {
		return strings.Compare(first.String(), second.String())
	})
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

// ToolsOfMise returns the tools of mise.toml files with every pattern written out.
func (p *Policy) ToolsOfMise() []MiseTool {
	var tools []MiseTool
	for _, tool := range p.MiseTools {
		tools = append(tools, tool.normal())
	}
	return tools
}

// ArgumentsOfDockerfiles returns the arguments that name the version of a tool,
// with every pattern written out and the hosts in order.
func (p *Policy) ArgumentsOfDockerfiles() []DockerfileArg {
	var arguments []DockerfileArg
	for _, argument := range p.DockerfileArgs {
		arguments = append(arguments, argument.normal())
	}
	return arguments
}

// releasedTool is what an entry of any of the lists says about the releases of a
// tool. Its owner is what the entry is about, as messages name it.
type releasedTool struct {
	list, owner      string
	repository       string
	releaseTag       string
	advisoryPackages []facts.AdvisoryPackage
}

func (p *Policy) releasedTools() []releasedTool {
	var tools []releasedTool
	for _, tool := range p.Tools() {
		tools = append(tools, releasedTool{inputList, tool.Action, tool.Repository, tool.ReleaseTag, tool.AdvisoryPackages})
	}
	for _, tool := range p.ToolsOfMise() {
		tools = append(tools, releasedTool{miseList, tool.Tool, tool.Repository, tool.ReleaseTag, tool.AdvisoryPackages})
	}
	for _, argument := range p.ArgumentsOfDockerfiles() {
		tools = append(tools, releasedTool{argumentList, argument.Arg, argument.Repository, argument.ReleaseTag, argument.AdvisoryPackages})
	}
	return tools
}

// ToolSource returns where the releases of a tool are published, in the form
// in which release notes are looked for.
func (p *Policy) ToolSource(repository string) (ReleaseSource, bool) {
	for _, tool := range p.releasedTools() {
		if facts.GitHubReleases.SamePackage(tool.repository, repository) {
			return ReleaseSource{Image: tool.repository, Repository: tool.repository, ReleaseTag: tool.releaseTag}, true
		}
	}
	return ReleaseSource{}, false
}

// oneExactTag reports whether a pattern gives one tag for one version.
func oneExactTag(pattern string) bool {
	return exactTag.MatchString(pattern) && strings.Count(pattern, versionMark) == 1
}

func (p *Policy) toolProblems(found *problemList) {
	places := map[string]bool{}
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
	}
	names := map[string]bool{}
	for _, tool := range p.MiseTools {
		if !miselock.ValidName(tool.Tool) {
			found.add("mise_tools: tool %q must be the name of one tool as mise.toml has it, in lower case, without a backend and without a pattern", tool.Tool)
		}
		if names[tool.Tool] {
			found.add("mise_tools: %s is listed twice", tool.Tool)
		}
		names[tool.Tool] = true
	}
	arguments, publishers := map[string]bool{}, map[string]string{}
	for _, argument := range p.DockerfileArgs {
		if !argumentName.MatchString(argument.Arg) {
			found.add("dockerfile_args: arg %q must be the name of one ARG as the Dockerfile has it, without a value and without a pattern", argument.Arg)
		}
		if arguments[argument.Arg] {
			found.add("dockerfile_args: %s is listed twice", argument.Arg)
		}
		arguments[argument.Arg] = true
		argument.hostProblems(found, publishers)
	}
	known := map[string]releasedTool{}
	for _, tool := range p.releasedTools() {
		tool.problems(found, known)
	}
}

// hostProblems also compares the entry with the publishers of the hosts of the
// entries before it, because a host belongs to one project.
func (a DockerfileArg) hostProblems(found *problemList, publishers map[string]string) {
	listed := map[string]bool{}
	for _, host := range a.Hosts {
		if host == gitHubHost || !downloadHost.MatchString(host) {
			found.add("dockerfile_args of %s: %q of hosts must be a host name in lowercase, without a port, other than github.com", a.Arg, host)
		}
		if listed[host] {
			found.add("dockerfile_args of %s: hosts lists %s twice", a.Arg, host)
		}
		listed[host] = true
		repository := facts.GitHubReleases.Canonical(a.Repository)
		if other, known := publishers[host]; known && other != repository {
			found.add("dockerfile_args: the host %s is listed for %s and for %s, and it can belong to one of them only", host, other, repository)
		}
		publishers[host] = repository
	}
}

// problems also compares the entry with the one before it of the same
// repository in any of the lists, because all are asked about the same releases.
func (t releasedTool) problems(found *problemList, known map[string]releasedTool) {
	if !github.ValidRepository(t.repository) {
		found.add("%s of %s: repository %q is not owner/name", t.list, t.owner, t.repository)
	}
	if !oneExactTag(t.releaseTag) {
		found.add("%s of %s: release_tag needs {version} once and nothing that stands for more than one tag", t.list, t.owner)
	}
	repository := facts.GitHubReleases.Canonical(t.repository)
	if other, listed := known[repository]; listed {
		if other.releaseTag != t.releaseTag {
			found.add("%s: %s has two different release_tag", t.list, repository)
		}
		if !slices.Equal(other.advisoryPackages, t.advisoryPackages) {
			found.add("%s: %s has two different advisory_packages, and every entry of a repository needs the same ones", t.list, repository)
		}
	}
	known[repository] = t
	names := map[string]bool{}
	for _, entry := range t.advisoryPackages {
		if !slices.Contains(advisoryEcosystems, entry.Ecosystem) {
			found.add("%s of %s: ecosystem %q of advisory_packages must be one of %s", t.list, t.owner, entry.Ecosystem, strings.Join(advisoryEcosystems, ", "))
		}
		if !packageName.MatchString(entry.Name) {
			found.add("%s of %s: name %q of advisory_packages must be the full name of one package, without a version and without a pattern", t.list, t.owner, entry.Name)
		}
		if name := strings.ToLower(entry.String()); names[name] {
			found.add("%s of %s: advisory_packages lists %s twice", t.list, t.owner, entry)
		} else {
			names[name] = true
		}
	}
}
