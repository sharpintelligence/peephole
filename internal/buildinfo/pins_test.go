package buildinfo_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const root = "../../"

// pinnedTool finds the version of a tool where the repository pins one, as in
// ARG HELM_VERSION=4.3.3 and syft-version: v1.57.2.
var pinnedTool = regexp.MustCompile(`(?i)\b([a-z0-9]+)[-_]version\s*[:=]\s*["']?v?([0-9][0-9a-z.-]*)`)

// miseTool finds a tool in mise.toml, as in uv = "0.13.5".
var miseTool = regexp.MustCompile(`(?m)^([a-z0-9-]+) = "([0-9][0-9a-z.-]*)"$`)

type manager struct {
	Files    []string `json:"managerFilePatterns"`
	Versions []string `json:"matchStrings"`
	Tool     string   `json:"depNameTemplate"`
}

// manages follows Renovate: a file pattern between slashes is an expression,
// and ^ and $ stand for the ends of the whole text, not of a line.
func (m manager) manages(path string) bool {
	return slices.ContainsFunc(m.Files, func(pattern string) bool {
		return regexp.MustCompile(strings.Trim(pattern, "/")).MatchString(path)
	})
}

// versionsIn returns where the patterns find a current version.
func (m manager) versionsIn(text string) map[int]bool {
	found := map[int]bool{}
	for _, pattern := range m.Versions {
		expression := regexp.MustCompile(pattern)
		group := 2 * expression.SubexpIndex("currentValue")
		for _, match := range expression.FindAllStringSubmatchIndex(text, -1) {
			found[match[group]] = true
		}
	}
	return found
}

func managers(t *testing.T) []manager {
	t.Helper()
	text, err := os.ReadFile(root + "renovate.json")
	if err != nil {
		t.Fatal(err)
	}
	var settings struct {
		Managers []manager `json:"customManagers"`
	}
	if err := json.Unmarshal(text, &settings); err != nil {
		t.Fatal(err)
	}
	return settings.Managers
}

func filesWithTools(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, pattern := range []string{"Dockerfile", "justfile", "mise.toml", ".github/*.yml", ".github/workflows/*.yml"} {
		paths, err := filepath.Glob(root + pattern)
		if err != nil || len(paths) == 0 {
			t.Fatalf("no file is named like %s: %v", pattern, err)
		}
		for _, path := range paths {
			text, err := os.ReadFile(path) //nolint:gosec // the paths are our own
			if err != nil {
				t.Fatal(err)
			}
			files[strings.TrimPrefix(filepath.ToSlash(path), root)] = string(text)
		}
	}
	return files
}

func TestRenovateFindsEveryPinnedTool(t *testing.T) {
	t.Parallel()

	known, versions, pinned := managers(t), map[string]string{}, 0
	for path, text := range filesWithTools(t) {
		for _, place := range pinnedTool.FindAllStringSubmatchIndex(text, -1) {
			pinned++
			tool, version := strings.ToLower(text[place[2]:place[3]]), text[place[4]:place[5]]
			by := slices.IndexFunc(known, func(candidate manager) bool { return candidate.manages(path) && candidate.versionsIn(text)[place[4]] })
			switch {
			case by < 0:
				t.Errorf("%s: no pattern in renovate.json finds %s %s", path, tool, version)
			case filepath.Base(known[by].Tool) != tool:
				t.Errorf("%s: renovate.json takes %s for %s", path, tool, known[by].Tool)
			}
			if earlier, isKnown := versions[tool]; isKnown && earlier != version {
				t.Errorf("%s has %s %s, another file has %s", path, tool, version, earlier)
			}
			versions[tool] = version
		}
	}
	if pinned == 0 {
		t.Error("no pinned tool was found")
	}
}

func TestEveryRenovatePatternFindsSomething(t *testing.T) {
	t.Parallel()

	files := filesWithTools(t)
	for _, known := range managers(t) {
		for _, pattern := range known.Versions {
			one, found := manager{Files: known.Files, Versions: []string{pattern}}, 0
			for path, text := range files {
				if one.manages(path) {
					found += len(one.versionsIn(text))
				}
			}
			if found == 0 {
				t.Errorf("%s: %s finds nothing", known.Tool, pattern)
			}
		}
	}
}

// TestToolsPinnedForMiseAgree holds a tool that mise installs to the version
// that another file pins, and to a pattern that lets Renovate move both.
func TestToolsPinnedForMiseAgree(t *testing.T) {
	t.Parallel()

	const settings = "mise.toml"
	known, files, elsewhere := managers(t), filesWithTools(t), map[string]string{}
	for _, text := range files {
		for _, match := range pinnedTool.FindAllStringSubmatch(text, -1) {
			elsewhere[strings.ToLower(match[1])] = match[2]
		}
	}
	twice := 0
	for _, place := range miseTool.FindAllStringSubmatchIndex(files[settings], -1) {
		tool, version := files[settings][place[2]:place[3]], files[settings][place[4]:place[5]]
		other, pinned := elsewhere[tool]
		if !pinned {
			continue
		}
		twice++
		if other != version {
			t.Errorf("%s has %s %s, another file has %s", settings, tool, version, other)
		}
		if !slices.ContainsFunc(known, func(candidate manager) bool {
			return filepath.Base(candidate.Tool) == tool && candidate.manages(settings) && candidate.versionsIn(files[settings])[place[4]]
		}) {
			t.Errorf("%s: no pattern in renovate.json finds %s %s", settings, tool, version)
		}
	}
	if twice == 0 {
		t.Error("no tool is pinned for mise and in another file")
	}
}
