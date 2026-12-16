package rendering

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
)

const (
	lockFile        = "Chart.lock"
	chartsDirectory = "charts"
	archiveSuffix   = ".tgz"
	versionMark     = "v"
)

var (
	exactVersion   = regexp.MustCompile(`^v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	dependencyName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	fetchable      = regexp.MustCompile(`^(https|oci)://[^\s]+$`)
)

type dependency struct {
	Name       string `yaml:"name"`
	Version    string `yaml:"version"`
	Repository string `yaml:"repository"`
}

type dependencyList struct {
	Dependencies []dependency `yaml:"dependencies"`
}

// dependencies returns the exact versions a chart needs and does not bring along.
func (r revision) dependencies(ctx context.Context, directory string) ([]dependency, error) {
	if r.has(path.Join(directory, legacyDependencies)) {
		return nil, problemf(facts.LayoutUnsupported, "it lists its dependencies in %s", legacyDependencies)
	}
	var declared, locked dependencyList
	if err := r.readList(ctx, path.Join(directory, render.ChartFile), &declared); err != nil {
		return nil, err
	}
	hasLock := r.has(path.Join(directory, lockFile))
	if hasLock {
		if err := r.readList(ctx, path.Join(directory, lockFile), &locked); err != nil {
			return nil, err
		}
		if len(locked.Dependencies) != len(declared.Dependencies) {
			return nil, problemf(facts.SourceUnpinned, "%s does not match %s", lockFile, render.ChartFile)
		}
	}
	var needed []dependency
	for index, wanted := range declared.Dependencies {
		isExact := exactVersion.MatchString(wanted.Version)
		if hasLock {
			pinned := locked.Dependencies[index]
			outdated := isExact && strings.TrimPrefix(wanted.Version, versionMark) != strings.TrimPrefix(pinned.Version, versionMark)
			if pinned.Name != wanted.Name || pinned.Repository != wanted.Repository || outdated {
				return nil, problemf(facts.SourceUnpinned, "%s does not match %s for %s", lockFile, render.ChartFile, wanted.Name)
			}
			wanted.Version, isExact = pinned.Version, exactVersion.MatchString(pinned.Version)
		}
		if !dependencyName.MatchString(wanted.Name) {
			return nil, problemf(facts.LayoutUnsupported, "the dependency %q has no usable name", wanted.Name)
		}
		if r.vendored(directory, wanted) {
			continue
		}
		switch {
		case !fetchable.MatchString(wanted.Repository):
			return nil, problemf(facts.LayoutUnsupported, "the dependency %s comes from %q, which cannot be downloaded", wanted.Name, wanted.Repository)
		case !isExact:
			return nil, problemf(facts.SourceUnpinned, "the dependency %s has no exact version", wanted.Name)
		}
		needed = append(needed, wanted)
	}
	return needed, nil
}

func (r revision) readList(ctx context.Context, file string, list *dependencyList) error {
	content, err := r.read(ctx, file)
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(content, list); err != nil {
		return problemf(facts.RenderFailed, "%s cannot be read", file)
	}
	return nil
}

func (r revision) vendored(directory string, wanted dependency) bool {
	local := path.Join(directory, chartsDirectory, wanted.Name)
	return r.has(local+"-"+wanted.Version+archiveSuffix) || r.has(path.Join(local, render.ChartFile))
}

func (a *analysis) downloadCharts(ctx context.Context, directory string, needed []dependency) ([]render.File, []facts.ArchiveUsed, error) {
	var files []render.File
	var used []facts.ArchiveUsed
	for _, wanted := range needed {
		content, err := a.enricher.options.Sources.Chart(ctx, wanted.Repository, wanted.Name, wanted.Version)
		if err != nil {
			return nil, nil, a.unavailable(ctx, "the chart "+wanted.Name+" "+wanted.Version, err)
		}
		files = append(files, render.File{Path: path.Join(directory, chartsDirectory, wanted.Name+"-"+wanted.Version+archiveSuffix), Content: content})
		used = append(used, archiveUsed(fmt.Sprintf("%s/%s %s", strings.TrimSuffix(wanted.Repository, "/"), wanted.Name, wanted.Version), content))
	}
	return files, used, nil
}

func (a *analysis) downloadRemotes(ctx context.Context, entries []string) ([]render.Remote, []facts.ArchiveUsed, error) {
	var remotes []render.Remote
	var used []facts.ArchiveUsed
	for _, entry := range entries {
		source, pinned := render.ParseRemote(entry)
		if !pinned {
			return nil, nil, problemf(facts.SourceUnpinned, "%s does not name a commit of a GitHub repository", entry)
		}
		content, err := a.enricher.options.Sources.SourceArchive(ctx, source.Repository, source.Commit)
		if err != nil {
			return nil, nil, a.unavailable(ctx, entry, err)
		}
		remotes = append(remotes, render.Remote{Entry: entry, Archive: content})
		used = append(used, archiveUsed(entry, content))
	}
	return remotes, used, nil
}

func archiveUsed(origin string, content []byte) facts.ArchiveUsed {
	sum := sha256.Sum256(content)
	return facts.ArchiveUsed{Origin: origin, SHA256: hex.EncodeToString(sum[:])}
}

func previousVersion(before []dependency, current dependency) string {
	index := slices.IndexFunc(before, func(candidate dependency) bool { return candidate.Name == current.Name })
	if index < 0 {
		return ""
	}
	return before[index].Version
}
