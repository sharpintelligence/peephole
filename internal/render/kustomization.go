package render

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// KustomizationNames are the file names kustomize looks for.
var KustomizationNames = []string{"kustomization.yaml", "kustomization.yml", "Kustomization"}

// ChartFile is the file every chart has.
const ChartFile = "Chart.yaml"

var (
	pinnedRemote = regexp.MustCompile(`^(?:https://)?github\.com/([A-Za-z0-9-]+/[A-Za-z0-9._-]+?)(?:\.git)?(?://([A-Za-z0-9._/-]+)|)\?ref=([0-9a-f]{40})$`)
	remoteMarks  = []string{"://", "?ref=", "git@", "git::", "github.com/", "github.com:", "gitlab.com/", "bitbucket.org/"}
)

// RemoteSource is a public GitHub repository at one commit.
type RemoteSource struct {
	Repository string
	Commit     string
	Directory  string
}

// IsRemote reports whether kustomize would download the entry.
func IsRemote(entry string) bool {
	return slices.ContainsFunc(remoteMarks, func(mark string) bool { return strings.Contains(entry, mark) })
}

// ParseRemote reads a remote entry that names a commit. Anything that can
// change later, such as a branch or a tag, is refused.
func ParseRemote(entry string) (RemoteSource, bool) {
	match := pinnedRemote.FindStringSubmatch(entry)
	if match == nil || slices.Contains(strings.Split(match[2], "/"), "..") {
		return RemoteSource{}, false
	}
	return RemoteSource{Repository: match[1], Commit: match[3], Directory: path.Clean("./" + match[2])}, true
}

// Bases returns the entries of a kustomization that can name another
// directory or a remote source.
func Bases(kustomization []byte) ([]string, error) {
	var parsed struct {
		Resources    []string `yaml:"resources"`
		Components   []string `yaml:"components"`
		Bases        []string `yaml:"bases"`
		Generators   []string `yaml:"generators"`
		Transformers []string `yaml:"transformers"`
		Validators   []string `yaml:"validators"`
	}
	if err := yaml.Unmarshal(kustomization, &parsed); err != nil {
		return nil, fmt.Errorf("read kustomization: %w", err)
	}
	return slices.Concat(parsed.Resources, parsed.Components, parsed.Bases, parsed.Generators, parsed.Transformers, parsed.Validators), nil
}

// ErrOutside means a path leaves the repository.
var ErrOutside = errors.New("the path leaves the repository")

// Within joins a relative path to a directory of the repository.
func Within(directory, relative string) (string, error) {
	joined := path.Join(directory, relative)
	if path.IsAbs(relative) || joined == ".." || strings.HasPrefix(joined, "../") || strings.ContainsAny(relative, "\\\x00") {
		return "", fmt.Errorf("%w: %s", ErrOutside, relative)
	}
	return joined, nil
}
