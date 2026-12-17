package gomodule

import (
	"context"
	"fmt"
	goversion "go/version"
	"maps"
	"slices"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

const (
	firstStrictVersion = "go1.21"
)

// buildList is the result of minimal version selection: the version of every
// module in the graph, and the versions whose go.mod file took part with what
// each requires.
type buildList struct {
	selected map[string]string
	loaded   map[module.Version][]module.Version
}

// step is a module whose go.mod file is read next. With all, everything
// below it counts as well, because something above it predates pruning.
type step struct {
	version module.Version
	all     bool
}

// selectVersions does what the go command does for a main module with graph
// pruning. Every go.mod file it reads must have the hash go.sum names, so the
// proxy cannot choose the outcome. It runs nothing and reads no source code.
func (a analysis) selectVersions(ctx context.Context, file moduleFile, sums checksums) (buildList, error) {
	list := buildList{selected: map[string]string{}, loaded: map[module.Version][]module.Version{}}
	read := map[module.Version]dependency{}
	planned := map[step]bool{}
	var steps []step
	plan := func(version module.Version, all bool) {
		if next := (step{version, all}); !planned[next] {
			planned[next] = true
			steps = append(steps, next)
		}
	}
	for _, path := range slices.Sorted(maps.Keys(file.requires)) {
		version := module.Version{Path: path, Version: file.requires[path].version}
		if err := list.require(a, version); err != nil {
			return buildList{}, err
		}
		plan(version, false)
	}
	for len(steps) > 0 {
		current := steps[0]
		steps = steps[1:]
		found, known := read[current.version]
		if !known {
			var err error
			if found, err = a.readDependency(ctx, current.version, sums); err != nil {
				return buildList{}, err
			}
			if needs := goPrefix + found.goText; goversion.Compare(needs, firstStrictVersion) >= 0 && goversion.Compare(needs, goPrefix+file.goText) > 0 {
				return buildList{}, refuse("%s needs Go %s, and go.mod is for %s", current.version, found.goText, file.goText)
			}
			read[current.version] = found
			list.loaded[current.version] = found.requires
			if err := list.checkSize(a); err != nil {
				return buildList{}, err
			}
		}
		for _, required := range found.requires {
			if err := list.require(a, required); err != nil {
				return buildList{}, err
			}
			if current.all || found.unpruned {
				plan(required, true)
			}
		}
	}
	for _, path := range slices.Sorted(maps.Keys(file.requires)) {
		if list.selected[path] != file.requires[path].version {
			return buildList{}, refuse("go.mod requires %s %s, but other modules raise it to %s", path, file.requires[path].version, list.selected[path])
		}
	}
	return list, nil
}

func (l buildList) hasLoaded(version module.Version) bool {
	_, loaded := l.loaded[version]
	return loaded
}

func (l buildList) require(a analysis, version module.Version) error {
	if a.mayBePrivate(version.Path) {
		return refuse("%s may be private, so no public service was asked about it", version.Path)
	}
	if current, known := l.selected[version.Path]; !known || semver.Compare(version.Version, current) > 0 {
		l.selected[version.Path] = version.Version
	}
	return l.checkSize(a)
}

// checkSize counts modules and read files: one file can name many modules,
// and one module can be read in many versions.
func (l buildList) checkSize(a analysis) error {
	if max(len(l.selected), len(l.loaded)) > a.client.maxGraph {
		return refuse("the module graph is too large")
	}
	return nil
}

func (a analysis) readDependency(ctx context.Context, version module.Version, sums checksums) (dependency, error) {
	want := sums[version].ModuleFile
	if want == "" {
		return dependency{}, refuse("go.sum has no hash of the go.mod file of %s, which the build reads", version)
	}
	content, err := a.client.ModuleFile(ctx, version)
	if err != nil {
		return dependency{}, fmt.Errorf("read the go.mod file of %s: %w", version, err)
	}
	got, err := hashModuleFile(content)
	if err != nil {
		return dependency{}, err
	}
	if got != want {
		return dependency{}, refuse("the go.mod file of %s is not the one go.sum names", version)
	}
	return parseDependency(version, content)
}
