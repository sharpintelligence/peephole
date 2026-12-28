package facts

import (
	"strconv"
	"strings"
)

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
// the input Input of the action Action, both in lower case, the file of a
// version manager, where Manager is that program and Name what it calls the
// tool, or a Dockerfile as the default of the argument Argument. It is several
// of them if a change moves the tool in each between the same two versions.
// ReleaseTag is the pattern of the release tags in the repository of the
// tool, as the policy gives it. None of it comes from the pull request.
// AdvisoryPackages are the names under which GitHub's global advisory database
// is searched for the tool, which the policy gives as well.
type ToolInput struct {
	Action           string            `json:"action"`
	Input            string            `json:"input"`
	Manager          string            `json:"manager,omitempty"`
	Name             string            `json:"name,omitempty"`
	Argument         string            `json:"argument,omitempty"`
	ReleaseTag       string            `json:"release_tag"`
	AdvisoryPackages []AdvisoryPackage `json:"advisory_packages,omitempty"`
}

// Managed reports whether the version stands in the file of a version manager.
// It can stand in other places as well.
func (t ToolInput) Managed() bool {
	return t.Manager != ""
}

// Passed reports whether a workflow passes the version to an action as an
// input. It can stand in other places as well.
func (t ToolInput) Passed() bool {
	return t.Action != ""
}

// Built reports whether the version is the default of an argument of a
// Dockerfile. It can stand in other places as well.
func (t ToolInput) Built() bool {
	return t.Argument != ""
}

// LockedArtifact is what a repository says about one file of a tool: its
// address, the address of the same file at GitHub's API if there is one, and
// its checksum with the algorithm in front. A lock file says it for a Platform.
// A Dockerfile says it on the line Line of File, which counts from one, and the
// address is then the one on that line with the version put in.
type LockedArtifact struct {
	Platform string `json:"platform,omitempty"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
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

// Dockerfile returns the path of the Dockerfile in which the version is the
// default of an argument, or nothing if it is in none.
func (u Update) Dockerfile() string {
	for _, artifact := range u.LockedArtifacts {
		if artifact.File != "" {
			return artifact.File
		}
	}
	return ""
}

// LockedPlatforms are the platforms for which a lock file names a file of the tool.
func (u Update) LockedPlatforms() []string {
	var platforms []string
	for _, artifact := range u.LockedArtifacts {
		if artifact.Platform != "" {
			platforms = append(platforms, artifact.Platform)
		}
	}
	return platforms
}

// LockedLines are the lines of a Dockerfile that download a file of the tool,
// as path:line.
func (u Update) LockedLines() []string {
	var lines []string
	for _, artifact := range u.LockedArtifacts {
		if artifact.File != "" {
			lines = append(lines, artifact.File+":"+strconv.Itoa(artifact.Line))
		}
	}
	return lines
}

// LockedBy names the files that say which files of the tool are used, for a
// sentence that is about any of them.
func (u Update) LockedBy() string {
	var names []string
	if file := u.Dockerfile(); file != "" {
		names = append(names, file)
	}
	if len(u.LockedPlatforms()) > 0 {
		names = append(names, MiseLock)
	}
	return strings.Join(names, " or ")
}
