package facts

import "strings"

const (
	// VersionMark stands in the pattern of a release tag for the version.
	VersionMark = "{version}"

	// DefaultToolTag is the pattern of a release tag when the policy gives none.
	DefaultToolTag = "v" + VersionMark

	// Mise is the Manager of a tool whose version stands in a MiseConfig file.
	Mise = "mise"
	// MiseConfig is the name of the file in which mise reads versions of tools.
	MiseConfig = "mise.toml"
	// MiseLock is the name of the lock file that mise writes beside it.
	MiseLock = "mise.lock"

	versionLetter = "v"
)

// ToolInput says how a repository names the version of a tool: a workflow as
// the input Input of the action Action, both in lower case, or the file of a
// version manager, where Manager is that program and Name what it calls the
// tool, or both if a change moves the tool in both places between the same two
// versions. ReleaseTag is the pattern of the release tags in the repository of the
// tool, as the policy gives it. None of it comes from the pull request.
// AdvisoryPackages are the names under which GitHub's global advisory database
// is searched for the tool, which the policy gives as well.
type ToolInput struct {
	Action           string            `json:"action"`
	Input            string            `json:"input"`
	Manager          string            `json:"manager,omitempty"`
	Name             string            `json:"name,omitempty"`
	ReleaseTag       string            `json:"release_tag"`
	AdvisoryPackages []AdvisoryPackage `json:"advisory_packages,omitempty"`
}

// Managed reports whether the version stands in the file of a version manager.
// It can stand in the input of an action as well.
func (t ToolInput) Managed() bool {
	return t.Manager != ""
}

// Passed reports whether a workflow passes the version to an action as an
// input. It can stand in the file of a version manager as well.
func (t ToolInput) Passed() bool {
	return t.Action != ""
}

// LockedArtifact is what a lock file says about the file of a tool for one
// platform: its address, the address of the same file at GitHub's API if there
// is one, and its checksum with the algorithm in front.
type LockedArtifact struct {
	Platform string `json:"platform"`
	URL      string `json:"url"`
	APIURL   string `json:"api_url,omitempty"`
	Checksum string `json:"checksum"`
}

// AdvisoryPackage is a package as GitHub's global advisory database names it.
type AdvisoryPackage struct {
	Ecosystem string `yaml:"ecosystem" json:"ecosystem"`
	Name      string `yaml:"name" json:"name"`
}

// String returns the ecosystem and the name.
func (p AdvisoryPackage) String() string {
	return p.Ecosystem + " " + p.Name
}

// ToolVersion returns the version that the value of an input stands for: the
// value without one v in front, which some inputs have and some do not.
func ToolVersion(value string) string {
	return strings.TrimPrefix(value, versionLetter)
}

// Tag returns the one release tag that the value of the input stands for: the
// pattern with the version in it. No other spelling of the tag counts.
func (t ToolInput) Tag(value string) string {
	return strings.Replace(t.ReleaseTag, VersionMark, ToolVersion(value), 1)
}

// VersionOfTag returns the version in a release tag of the tool, and whether
// the tag has the form of the pattern at all.
func (t ToolInput) VersionOfTag(tag string) (string, bool) {
	before, after, _ := strings.Cut(t.ReleaseTag, VersionMark)
	rest, starts := strings.CutPrefix(tag, before)
	found, ends := strings.CutSuffix(rest, after)
	return found, starts && ends && found != ""
}

// TagPrefix returns what the release tags start with whose version starts with
// the given text.
func (t ToolInput) TagPrefix(version string) string {
	before, _, _ := strings.Cut(t.ReleaseTag, VersionMark)
	return before + version
}
