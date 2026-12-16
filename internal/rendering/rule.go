// Package rendering finds the charts and kustomizations a pull request
// changes, collects what is needed to render them before and after, and turns
// the render worker's answers into a rollback report.
package rendering

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/pathglob"
	"github.com/sharpintelligence/peephole/internal/render"
)

const (
	repositoryRoot = "."
	rootRelease    = "release"
	anyDepth       = "**"
)

// Rule says where charts or kustomizations are and how they are installed.
// Exactly one of Chart and Kustomization is set.
type Rule struct {
	Chart         string   `yaml:"chart"`
	Kustomization string   `yaml:"kustomization"`
	Values        []string `yaml:"values"`
	Release       string   `yaml:"release"`
	Namespace     string   `yaml:"namespace"`
	SkipCRDs      bool     `yaml:"skip_crds"`
	KubeVersion   string   `yaml:"kube_version"`
	APIVersions   []string `yaml:"api_versions"`
}

// Validate reports whether the rule can be used.
func (r Rule) Validate() error {
	if (r.Chart == "") == (r.Kustomization == "") {
		return errors.New("needs exactly one of chart and kustomization")
	}
	if pattern := r.Chart + r.Kustomization; pattern != repositoryRoot {
		if err := pathglob.Validate(pattern); err != nil {
			return err
		}
	}
	if r.Kustomization != "" && (len(r.Values)+len(r.APIVersions) > 0 || r.Release+r.KubeVersion != "" || r.SkipCRDs) {
		return errors.New("only a chart can have values, release, kube_version, api_versions and skip_crds")
	}
	for _, file := range r.Values {
		if file == "" || path.IsAbs(file) || strings.Contains(file, ",") {
			return fmt.Errorf("values: %q must be relative to the chart and contain no comma", file)
		}
	}
	return nil
}

func (r Rule) covers(kind render.Kind, directory string) bool {
	pattern := r.Chart
	if kind == render.Kustomization {
		pattern = r.Kustomization
	}
	if pattern == "" || pattern == repositoryRoot || directory == repositoryRoot {
		return pattern == directory
	}
	segments := strings.Split(pattern, "/")
	if !slices.Contains(segments, anyDepth) && len(segments) != strings.Count(directory, "/")+1 {
		return false
	}
	last := segments[len(segments)-1]
	named, err := path.Match(last, path.Base(directory))
	return pathglob.Match(pattern, directory) && (last == anyDepth || err == nil && named)
}

func (r Rule) unit(kind render.Kind, directory string) render.Unit {
	unit := render.Unit{Kind: kind, Directory: directory, Namespace: r.Namespace}
	if kind == render.Kustomization {
		return unit
	}
	unit.Release, unit.SkipCRDs, unit.KubeVersion, unit.APIVersions = r.Release, r.SkipCRDs, r.KubeVersion, r.APIVersions
	if unit.Release == "" {
		unit.Release = path.Base(directory)
		if directory == repositoryRoot {
			unit.Release = rootRelease
		}
	}
	if unit.Namespace == "" {
		unit.Namespace = unit.Release
	}
	for _, file := range r.Values {
		unit.Values = append(unit.Values, path.Join(directory, file))
	}
	return unit
}
