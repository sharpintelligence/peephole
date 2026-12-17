package renderworker

import (
	"archive/tar"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
)

const (
	chartsDirectory    = "charts/"
	templatesDirectory = "templates/"
	archiveSuffix      = ".tgz"
	legacyDependencies = "requirements.yaml"
	maxChartDepth      = 5
)

var (
	chartFiles       = []string{render.ChartFile, "Chart.lock", valuesFile}
	chartDirectories = []string{templatesDirectory, "crds/", chartsDirectory}
)

// chartTree holds the files of a chart and of every chart inside it, with
// packaged ones unpacked. Names start with the location of their chart.
type chartTree struct {
	files  map[string][]byte
	charts []string
}

func (s *side) inspectChart() error {
	for _, name := range append(slices.Clone(s.unit.Values), path.Join(s.unit.Directory, valuesFile)) {
		var values map[string]any
		if err := yaml.Unmarshal(s.inspected.files.files[name], &values); err == nil && values[sopsField] != nil {
			s.encrypted = append(s.encrypted, name)
		}
	}
	content := map[string][]byte{}
	for name, data := range s.inspected.files.files {
		if relative, inside := s.insideChart(name); inside {
			content[relative] = data
		}
	}
	s.tree = &chartTree{files: map[string][]byte{}}
	return s.walkChart("", content, 0)
}

func (s *side) insideChart(name string) (string, bool) {
	if s.unit.Directory == "." {
		return name, true
	}
	return strings.CutPrefix(name, s.unit.Directory+"/")
}

func (s *side) usesInChart(name string) bool {
	if slices.Contains(s.unit.Values, name) {
		return true
	}
	relative, inside := s.insideChart(name)
	return inside && (slices.Contains(chartFiles, relative) || slices.ContainsFunc(chartDirectories, func(directory string) bool { return strings.HasPrefix(relative, directory) }))
}

func (s *side) walkChart(location string, content map[string][]byte, depth int) error {
	if depth > maxChartDepth {
		return failed(facts.RenderTooLarge, "charts are nested more than %d deep", maxChartDepth)
	}
	s.tree.charts = append(s.tree.charts, location)
	children := map[string]map[string][]byte{}
	for name, data := range content {
		relative, isChild := strings.CutPrefix(name, chartsDirectory)
		folder, inside, isFolder := strings.Cut(relative, "/")
		switch {
		case !isChild, !isFolder && !strings.HasSuffix(relative, archiveSuffix):
			s.tree.files[location+name] = data
		case isFolder:
			addTo(children, folder, inside, data)
		default:
			if err := s.unpackChart(data, children); err != nil {
				return err
			}
		}
	}
	for _, list := range []string{render.ChartFile, legacyDependencies} {
		if missing := missingDependency(content[list], children); missing != "" {
			return failed(facts.DependencyMissing, "%s of %s needs %s, which is not there", list, s.unit.Directory+"/"+location, missing)
		}
	}
	for folder, child := range children {
		if err := s.walkChart(location+chartsDirectory+folder+"/", child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (s *side) unpackChart(archive []byte, children map[string]map[string][]byte) error {
	own := ""
	return unpack(archive, func(header *tar.Header, content []byte) error {
		if slices.Contains([]byte{tar.TypeDir, tar.TypeXGlobalHeader}, header.Typeflag) {
			return nil
		}
		if s.unpacked += len(content); s.unpacked > maxArchiveBytes {
			return failed(facts.RenderTooLarge, "the packaged charts are too large")
		}
		folder, inside, isBelow := strings.Cut(header.Name, "/")
		_, isKnown := children[folder][inside]
		isOther := own != "" && own != folder || own == "" && children[folder] != nil
		if header.Typeflag != tar.TypeReg || !isBelow || path.Clean(inside) != inside || !filepath.IsLocal(inside) || isKnown || isOther {
			return failed(facts.SourceUnreadable, "a packaged chart holds more than the plain files of one chart")
		}
		own = folder
		addTo(children, folder, inside, content)
		return nil
	})
}

func addTo(children map[string]map[string][]byte, folder, name string, data []byte) {
	if children[folder] == nil {
		children[folder] = map[string][]byte{}
	}
	children[folder][name] = data
}

func missingDependency(list []byte, children map[string]map[string][]byte) string {
	var declared struct {
		Dependencies []struct {
			Name string `yaml:"name"`
		} `yaml:"dependencies"`
	}
	if err := yaml.Unmarshal(list, &declared); err != nil {
		return "a readable list of dependencies"
	}
	available := map[string]bool{}
	for folder, child := range children {
		var chart struct {
			Name string `yaml:"name"`
		}
		_ = yaml.Unmarshal(child[render.ChartFile], &chart)
		available[folder], available[chart.Name] = true, true
	}
	for _, dependency := range declared.Dependencies {
		if !available[dependency.Name] {
			return dependency.Name
		}
	}
	return ""
}
