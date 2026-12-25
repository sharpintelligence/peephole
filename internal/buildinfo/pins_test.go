package buildinfo_test

import (
	"encoding/json"
	"fmt"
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

// pinnedByAction finds the version of the tool an action installs, as in
// uses: jdx/mise-action@... with version: 2026.10.10.
var pinnedByAction = regexp.MustCompile(`uses: [\w.-]+/([\w.-]+?)(?:-action)?@.*\n(?: +[^ -].*\n)*? +with:\n(?: +[^ -].*\n)*? +version: ["']?v?([0-9][0-9a-z.-]*)`)

var (
	miseTools = regexp.MustCompile(`(?m)^\[tools\]\n((?:[^\[\n].*\n|\n)*)`)
	miseTool  = regexp.MustCompile(`(?m)^([\w-]+) = "([0-9][0-9a-z.-]*)"$`)
)

var cooldown = regexp.MustCompile(`(?m)^ +default-days: ([0-9]+)$`)

var goImage = regexp.MustCompile(`(?im)^FROM .*\bgolang\b(?::([0-9.]+))?`)

type pin struct {
	tool, version string
	at            int
}

func pinsIn(text string, expression *regexp.Regexp) []pin {
	var pins []pin
	for _, place := range expression.FindAllStringSubmatchIndex(text, -1) {
		pins = append(pins, pin{tool: strings.ToLower(text[place[2]:place[3]]), version: text[place[4]:place[5]], at: place[4]})
	}
	return pins
}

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

type rule struct {
	Packages           []string `json:"matchPackageNames"`
	Schedule           []string `json:"schedule"`
	UpdateNotScheduled *bool    `json:"updateNotScheduled"`
}

type settings struct {
	Enabled      []string  `json:"enabledManagers"`
	Age          string    `json:"minimumReleaseAge"`
	ChecksFilter string    `json:"internalChecksFilter"`
	Rules        []rule    `json:"packageRules"`
	Managers     []manager `json:"customManagers"`
}

func renovate(t *testing.T) settings {
	t.Helper()
	text, err := os.ReadFile(root + "renovate.json")
	if err != nil {
		t.Fatal(err)
	}
	var known settings
	if err := json.Unmarshal(text, &known); err != nil {
		t.Fatal(err)
	}
	return known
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

func toolsOfMise(t *testing.T, text string) []pin {
	t.Helper()
	section := miseTools.FindStringSubmatch(text)
	if section == nil {
		t.Fatal("mise.toml has no [tools]")
	}
	tools := pinsIn(section[1], miseTool)
	if lines := len(strings.Fields(strings.ReplaceAll(section[1], " ", ""))); lines != len(tools) {
		t.Fatalf("%d of %d lines in [tools] of mise.toml pin a version:\n%s", len(tools), lines, section[1])
	}
	return tools
}

func TestRenovateFindsEveryPinnedTool(t *testing.T) {
	t.Parallel()

	known, files := renovate(t), filesWithTools(t)
	versions, names := map[string]string{}, map[string]string{}
	agree := func(path string, found pin, name string) {
		if earlier, isKnown := versions[found.tool]; isKnown && earlier != found.version {
			t.Errorf("%s has %s %s, another file has %s", path, found.tool, found.version, earlier)
		}
		if earlier, isKnown := names[found.tool]; isKnown && earlier != name {
			t.Errorf("%s: Renovate updates %s as %s here and as %s in another file, in separate pull requests", path, found.tool, name, earlier)
		}
		versions[found.tool], names[found.tool] = found.version, name
	}

	if !slices.Contains(known.Enabled, "mise") {
		t.Error("renovate.json does not enable the manager for mise.toml")
	}
	for _, found := range toolsOfMise(t, files["mise.toml"]) {
		agree("mise.toml", found, found.tool)
	}

	for _, expression := range []*regexp.Regexp{pinnedTool, pinnedByAction} {
		pinned := 0
		for path, text := range files {
			for _, found := range pinsIn(text, expression) {
				pinned++
				by := slices.IndexFunc(known.Managers, func(candidate manager) bool {
					return candidate.manages(path) && candidate.versionsIn(text)[found.at]
				})
				if by < 0 {
					t.Errorf("%s: no pattern in renovate.json finds %s %s", path, found.tool, found.version)
					continue
				}
				name := known.Managers[by].Tool
				if filepath.Base(name) != found.tool {
					t.Errorf("%s: renovate.json takes %s for %s", path, found.tool, name)
				}
				agree(path, found, name)
			}
		}
		if pinned == 0 {
			t.Errorf("no pinned tool was found with %s", expression)
		}
	}
}

func TestPinnedByActionReadsTheWholeStep(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		step string
		want []string
	}{
		"with directly after uses": {
			step: "      - uses: foo/bar-action@abc # v1\n        with:\n          version: 1.2.3\n",
			want: []string{"bar 1.2.3"},
		},
		"other keys before with": {
			step: "      - uses: foo/bar-action@abc # v1\n        id: bar\n        env:\n          A: b\n        with:\n          version: 1.2.3\n",
			want: []string{"bar 1.2.3"},
		},
		"with of the next step": {
			step: "      - uses: foo/bar-action@abc # v1\n        id: bar\n      - uses: foo/baz@abc\n        with:\n          version: 1.2.3\n",
			want: []string{"baz 1.2.3"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var got []string
			for _, found := range pinsIn(test.step, pinnedByAction) {
				got = append(got, found.tool+" "+found.version)
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("found %q, want %q", got, test.want)
			}
		})
	}
}

func TestVulnerabilityScanUsesTheGoOfTheImages(t *testing.T) {
	t.Parallel()

	files := filesWithTools(t)
	tools := toolsOfMise(t, files["mise.toml"])
	at := slices.IndexFunc(tools, func(tool pin) bool { return tool.tool == "go" })
	if at < 0 {
		t.Fatal("mise.toml does not pin go")
	}
	images := goImage.FindAllStringSubmatch(files["Dockerfile"], -1)
	if len(images) == 0 {
		t.Fatal("the Dockerfile has no golang image")
	}
	for _, image := range images {
		if image[1] != tools[at].version {
			t.Errorf("mise.toml has go %s, the Dockerfile has %q: govulncheck would check another standard library than the published one", tools[at].version, image[0])
		}
	}
}

func TestMiseLockHasThePinnedVersions(t *testing.T) {
	t.Parallel()

	lock, err := os.ReadFile(root + "mise.lock")
	if err != nil {
		t.Fatal(err)
	}
	for _, found := range toolsOfMise(t, filesWithTools(t)["mise.toml"]) {
		if entry := fmt.Sprintf("[[tools.%s]]\nversion = %q\n", found.tool, found.version); !strings.Contains(string(lock), entry) {
			t.Errorf("mise.lock does not have %s %s: run mise lock", found.tool, found.version)
		}
	}
}

func TestEveryRenovatePatternFindsSomething(t *testing.T) {
	t.Parallel()

	files := filesWithTools(t)
	for _, known := range renovate(t).Managers {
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

func setInOnePlace(t *testing.T, settings ...string) {
	t.Helper()
	text, err := os.ReadFile(root + "renovate.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, setting := range settings {
		if places := strings.Count(string(text), `"`+setting+`"`); places != 1 {
			t.Errorf("renovate.json has %s in %d places, want one: the last rule that matches an update wins", setting, places)
		}
	}
}

func TestRenovateWaitsAsLongAsDependabot(t *testing.T) {
	t.Parallel()

	known := renovate(t)
	if known.ChecksFilter != "strict" {
		t.Errorf("internalChecksFilter is %q: Renovate would open a branch, and CI would run a release, before its age is reached", known.ChecksFilter)
	}
	dependabot := filesWithTools(t)[".github/dependabot.yml"]
	waits := cooldown.FindAllStringSubmatch(dependabot, -1)
	if ecosystems := strings.Count(dependabot, "package-ecosystem:"); len(waits) == 0 || len(waits) != ecosystems {
		t.Fatalf("%d of %d ecosystems in dependabot.yml have a cooldown", len(waits), ecosystems)
	}
	for _, wait := range waits {
		if want := wait[1] + " days"; known.Age != want {
			t.Errorf("Renovate waits %q, Dependabot %q", known.Age, want)
		}
	}

	setInOnePlace(t, "minimumReleaseAge", "internalChecksFilter")
}

func TestRenovateChangesMiseOnceAWeek(t *testing.T) {
	t.Parallel()

	const name = "jdx/mise"
	known := renovate(t)
	if !slices.ContainsFunc(known.Managers, func(candidate manager) bool { return candidate.Tool == name }) {
		t.Fatalf("no manager in renovate.json updates %s", name)
	}
	at := slices.IndexFunc(known.Rules, func(candidate rule) bool { return slices.Contains(candidate.Packages, name) })
	if at < 0 {
		t.Fatalf("no rule in renovate.json is for %s", name)
	}
	mise := known.Rules[at]
	if want := []string{"* 0-3 * * 1"}; !slices.Equal(mise.Schedule, want) {
		t.Errorf("the schedule of %s is %q, want %q", name, mise.Schedule, want)
	}
	if mise.UpdateNotScheduled == nil || *mise.UpdateNotScheduled {
		t.Errorf("Renovate would push each release of %s to an open pull request outside the schedule", name)
	}
	setInOnePlace(t, "schedule", "updateNotScheduled")
}
