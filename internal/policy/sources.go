package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	versionMark      = "{version}"
	underscoredMark  = "{version_}"
	underscore       = "_"
	dot              = "."
	anyText          = "*"
	patternCharacter = anyText + "?[]{}"
	versionLetter    = "v"
	hostCharacters   = "abcdefghijklmnopqrstuvwxyz0123456789-."
	hostLetters      = "abcdefghijklmnopqrstuvwxyz"
	hyphen           = "-"
	gitHubHost       = "github.com"
	maxChangelogPath = 200
)

var (
	plainVersion       = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
	leadingVersion     = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*`)
	leadingUnderscored = regexp.MustCompile(`^[0-9]+(_[0-9]+)*`)
	tagPattern         = regexp.MustCompile(`^[A-Za-z0-9._/@+-]*\{version\}[A-Za-z0-9._/@+-]*\*?$`)
	changelogPath      = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)
)

// ReleaseSource names the repository in which an image's releases are
// published. The operator writes it, because it decides what a reviewer
// believes about an image. ImageTag and ReleaseTag say where the version is in
// a tag, such as {version}-alpine and v{version}; {version_} in a release tag
// stands for a version written with underscores. The git tags of the
// repository follow ReleaseTag as well. Without patterns both tags are the
// version, with or without a leading v.
//
// Repository is on GitHub unless Forgejo names the host of a Forgejo server
// that has it. The host is believed because the operator wrote it, like the
// repository.
//
// Changelog is the path of a file from the root of a repository on GitHub. The
// lines it gains between the tags of two versions are then the release notes,
// and the releases of the repository are not.
type ReleaseSource struct {
	Image      string `yaml:"image" json:"image"`
	Repository string `yaml:"repository" json:"repository"`
	ImageTag   string `yaml:"image_tag" json:"image_tag"`
	ReleaseTag string `yaml:"release_tag" json:"release_tag"`
	Forgejo    string `yaml:"forgejo" json:"forgejo,omitempty"`
	Changelog  string `yaml:"changelog" json:"changelog,omitempty"`
}

// Key identifies the repository of the source among all hosts: owner/name on
// GitHub, and host/owner/name on a Forgejo server.
func (s ReleaseSource) Key() string {
	if s.Forgejo == "" {
		return s.Repository
	}
	return s.Forgejo + "/" + s.Repository
}

// VersionOfImage returns the version in an image tag, or false when the tag
// does not have the form of this source or does not name a plain version.
func (s ReleaseSource) VersionOfImage(tag string) (string, bool) {
	return versionIn(s.ImageTag, tag)
}

// VersionOfRelease returns the version a release tag starts with, and whether
// the tag is nothing but this version in the form of the source.
func (s ReleaseSource) VersionOfRelease(tag string) (version string, plain bool) {
	before, after, underscored := s.releasePattern()
	rest := strings.TrimPrefix(tag, versionLetter)
	if s.ReleaseTag != "" {
		found := false
		if rest, found = strings.CutPrefix(tag, before); !found {
			return "", false
		}
	}
	if !underscored {
		version = leadingVersion.FindString(rest)
		return version, version != "" && rest == version+after
	}
	version = leadingUnderscored.FindString(rest)
	return strings.ReplaceAll(version, underscore, dot), version != "" && rest == version+after
}

func (s ReleaseSource) releasePattern() (before, after string, underscored bool) {
	if before, after, underscored = strings.Cut(s.ReleaseTag, underscoredMark); underscored {
		return before, after, true
	}
	before, after, _ = strings.Cut(s.ReleaseTag, versionMark)
	return before, after, false
}

// ReleasePrefixes returns what release tags start with whose version starts
// with the given text.
func (s ReleaseSource) ReleasePrefixes(version string) []string {
	if s.ReleaseTag == "" {
		return []string{version, versionLetter + version}
	}
	before, _, underscored := s.releasePattern()
	if underscored {
		version = strings.ReplaceAll(version, dot, underscore)
	}
	return []string{before + version}
}

// Spellings returns the source, and after it the same source with the v in
// front of release versions left out or added, because a repository can have
// used both. A source without a pattern for its release tags means both by
// itself and is the only one.
func (s ReleaseSource) Spellings() []ReleaseSource {
	if s.ReleaseTag == "" {
		return []ReleaseSource{s}
	}
	other := s
	before, _, _ := s.releasePattern()
	rest := strings.TrimPrefix(s.ReleaseTag, before)
	if shorter, found := strings.CutSuffix(before, versionLetter); found {
		other.ReleaseTag = shorter + rest
	} else {
		other.ReleaseTag = before + versionLetter + rest
	}
	return []ReleaseSource{s, other}
}

func versionIn(pattern, tag string) (string, bool) {
	if pattern == "" {
		found := strings.TrimPrefix(tag, versionLetter)
		return found, plainVersion.MatchString(found)
	}
	before, after, _ := strings.Cut(pattern, versionMark)
	rest, found := strings.CutPrefix(tag, before)
	if !found {
		return "", false
	}
	if ending, open := strings.CutSuffix(after, anyText); open {
		length := len(rest) - len(strings.TrimLeft(rest, "0123456789."))
		version := strings.TrimRight(rest[:length], ".")
		return version, strings.HasPrefix(rest[len(version):], ending) && plainVersion.MatchString(version)
	}
	version, found := strings.CutSuffix(rest, after)
	return version, found && plainVersion.MatchString(version)
}

// ReleaseSource returns the source the operator named for an image.
func (p *Policy) ReleaseSource(image string) (ReleaseSource, bool) {
	name := facts.Container.Canonical(image)
	for _, source := range p.ReleaseSources {
		if source.Image == name {
			return source, true
		}
	}
	return ReleaseSource{}, false
}

// ReleaseRepository returns the repository on GitHub, as owner/name, whose
// releases are believed to be those of a Go module or of a package of pypi.org:
// the one that the path of a module names on github.com, and otherwise the one
// that the operator named. No other update has one here.
func (p *Policy) ReleaseRepository(update facts.Update) (string, bool) {
	if update.Datasource == facts.PyPI {
		source, known := p.PackageSource(update.Package)
		return source.Repository, known
	}
	if update.Datasource != facts.Go {
		return "", false
	}
	source, known := p.ModuleSource(update.Package)
	return source.Repository, known
}

// ReleaseSourcesDigest identifies the lists that name the sources of images,
// of the tools that actions install, of the tools of mise.toml, of the tools
// that a Dockerfile downloads, of Go modules and of packages of pypi.org, so that reviews made with other lists can be told
// apart. A list that a policy does not have leaves its digest as it was before
// peephole knew that list. A release_tag that is left out of an entry for a
// module is not the same as v{version} written out.
func (p *Policy) ReleaseSourcesDigest() (string, error) {
	var lists any = p.ReleaseSources
	if tools, packages := p.releasedTools(), p.packageSources(); len(tools)+len(p.ModuleSources)+len(packages) > 0 {
		lists = struct {
			ReleaseSources []ReleaseSource `json:"release_sources"`
			ToolInputs     []ToolInput     `json:"tool_inputs"`
			MiseTools      []MiseTool      `json:"mise_tools,omitempty"`
			DockerfileArgs []DockerfileArg `json:"dockerfile_args,omitempty"`
			ModuleSources  []ModuleSource  `json:"module_sources,omitempty"`
			PackageSources []PackageSource `json:"package_sources,omitempty"`
		}{p.ReleaseSources, p.Tools(), p.ToolsOfMise(), p.ArgumentsOfDockerfiles(), p.ModuleSources, packages}
	}
	encoded, err := json.Marshal(lists)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return versionPrefix + hex.EncodeToString(sum[:]), nil
}

func (p *Policy) releaseSourceProblems(found *problemList) {
	seen := map[string]bool{}
	for _, source := range p.ReleaseSources {
		canonical := facts.Container.Canonical(source.Image)
		if source.Image == "" || source.Image != canonical || strings.ContainsAny(source.Image, patternCharacter) {
			found.add("release_sources: image %q must be a full name in canonical form, such as docker.io/library/nginx", source.Image)
		}
		if seen[canonical] {
			found.add("release_sources: %s is listed twice", canonical)
		}
		seen[canonical] = true
		if !github.ValidRepository(source.Repository) {
			found.add("release_sources of %s: repository %q is not owner/name", source.Image, source.Repository)
		}
		if problem := forgejoHostProblem(source.Forgejo); source.Forgejo != "" && problem != "" {
			found.add("release_sources of %s: %s", source.Image, problem)
		}
		if (source.ImageTag == "") != (source.ReleaseTag == "") {
			found.add("release_sources of %s: image_tag and release_tag belong together", source.Image)
		}
		for field, pattern := range map[string]string{"image_tag": source.ImageTag, "release_tag": source.ReleaseTag} {
			if field == "release_tag" {
				pattern = strings.Replace(pattern, underscoredMark, versionMark, 1)
			}
			if pattern != "" && (!tagPattern.MatchString(pattern) || strings.Count(pattern, versionMark) != 1) {
				found.add("release_sources of %s: %s needs {version} once, and may end in *", source.Image, field)
			}
		}
		if strings.HasSuffix(source.ReleaseTag, anyText) {
			found.add("release_sources of %s: release_tag must not end in *", source.Image)
		}
		if problem := changelogProblem(source.Changelog); problem != "" {
			found.add("release_sources of %s: %s", source.Image, problem)
		}
		if source.Changelog != "" && source.Forgejo != "" {
			found.add("release_sources of %s: a changelog file is read only from GitHub, so changelog and forgejo exclude each other", source.Image)
		}
	}
}

// changelogProblem says why a path is not in the one form that names a file
// below the root of a repository.
func changelogProblem(path string) string {
	upwards := func(element string) bool { return strings.Trim(element, dot) == "" }
	if path == "" || len(path) <= maxChangelogPath && changelogPath.MatchString(path) && !slices.ContainsFunc(strings.Split(path, pathSeparator), upwards) {
		return ""
	}
	return fmt.Sprintf("changelog %q must be the path of one file from the root of the repository, such as docs/CHANGELOG.md, of at most %d letters, digits, dots, hyphens, underscores and slashes", path, maxChangelogPath)
}

// forgejoHostProblem says why a host is not in the one form that names a
// server and nothing else: no scheme, port, path, address or upper case.
func forgejoHostProblem(host string) string {
	labels := strings.Split(host, dot)
	switch {
	case strings.Trim(host, hostCharacters) != "":
		return fmt.Sprintf("forgejo %q may hold only lowercase letters, digits, hyphens and dots, so no scheme, port or path", host)
	case len(labels) == 1 || slices.ContainsFunc(labels, func(label string) bool {
		return label == "" || strings.HasPrefix(label, hyphen) || strings.HasSuffix(label, hyphen)
	}):
		return fmt.Sprintf("forgejo %q is not a full host name, such as codeberg.org", host)
	case !strings.ContainsAny(labels[len(labels)-1], hostLetters):
		return fmt.Sprintf("forgejo %q is an address, and a host needs a name", host)
	case host == gitHubHost || strings.HasSuffix(host, dot+gitHubHost):
		return host + " is not a Forgejo server; leave forgejo out for a repository on GitHub"
	}
	return ""
}

// ValidSourceKey reports whether key has a form that ReleaseSource.Key
// returns: owner/name, or host/owner/name with the host of a Forgejo server.
func ValidSourceKey(key string) bool {
	host, repository, _ := strings.Cut(key, "/")
	return github.ValidRepository(key) || forgejoHostProblem(host) == "" && github.ValidRepository(repository)
}
