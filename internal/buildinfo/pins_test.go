package buildinfo_test

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const root = "../../"

// pinnedTool finds the version of a tool where the repository pins one, as in
// ARG HELM_VERSION=4.3.3, syft-version: v1.57.2, cosign-release: v3.1.4 and
// govulncheck_version := "v1.10.0".
var pinnedTool = regexp.MustCompile(`(?i)\b([a-z0-9]+)[-_](?:version|release)\s*(?::=|[:=])\s*["']?v?([0-9][0-9a-z.-]*)`)

// pinnedImage finds the tag and the digest of an image, as in
// mirror.gcr.io/library/postgres:18-alpine@sha256:... in a command.
var pinnedImage = regexp.MustCompile(`([\w.-]+):([\w.-]+)@(sha256:[0-9a-f]{64})`)

// baseImage finds the images Dependabot reads, those in a FROM of the Dockerfile.
var baseImage = regexp.MustCompile(`(?m)^FROM (?:--platform=\S+ )?(?:\S+/)?([\w.-]+):[\w.-]+@sha256:[0-9a-f]{64}`)

// pinnedByAction finds the version of the tool an action installs, as in
// uses: jdx/mise-action@... with version: 2026.10.10.
var pinnedByAction = regexp.MustCompile(`uses: [\w.-]+/([\w.-]+?)(?:-action)?@.*\n(?: +[^ -].*\n)*? +with:\n(?: +[^ -].*\n)*? +version: ["']?v?([0-9][0-9a-z.-]*)`)

var (
	miseTools = regexp.MustCompile(`(?m)^\[tools\]\n((?:[^\[\n].*\n|\n)*)`)
	miseTool  = regexp.MustCompile(`(?m)^([\w-]+) = "([0-9][0-9a-z.-]*)"$`)
)

var cooldown = regexp.MustCompile(`(?m)^ +default-days: ([0-9]+)$`)

// numberedTag matches the tags that Renovate's versioning for images can read,
// as 18-alpine and v8.30.1.
var numberedTag = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+)*\w*(?:-.*)?$`)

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
	Strategy string   `json:"matchStringsStrategy"`
	Value    string   `json:"currentValueTemplate"`
	Release  string   `json:"extractVersionTemplate"`
	Tool     string   `json:"depNameTemplate"`
	Package  string   `json:"packageNameTemplate"`
	Source   string   `json:"datasourceTemplate"`
	Scheme   string   `json:"versioningTemplate"`
}

// manages follows Renovate: a file pattern between slashes is an expression,
// and ^ and $ stand for the ends of the whole text, not of a line.
func (m manager) manages(path string) bool {
	return slices.ContainsFunc(m.Files, func(pattern string) bool {
		return regexp.MustCompile(strings.Trim(pattern, "/")).MatchString(path)
	})
}

// repository follows Renovate, which looks a tool up by its name if it has no
// packageNameTemplate.
func (m manager) repository() string {
	return cmp.Or(m.Package, m.Tool)
}

// tagOf returns the release tag that Renovate asks for if a file has the value.
func (m manager) tagOf(value string) string {
	const written = "{{{currentValue}}}"
	return strings.ReplaceAll(cmp.Or(m.Value, written), written, value)
}

// versionsIn returns where the patterns find a current version.
func (m manager) versionsIn(text string) map[int]bool {
	return m.placesOf("currentValue", text)
}

func (m manager) placesOf(group, text string) map[int]bool {
	found := map[int]bool{}
	for _, pattern := range m.Versions {
		expression := regexp.MustCompile(pattern)
		at := expression.SubexpIndex(group)
		if at < 0 {
			continue
		}
		for _, match := range expression.FindAllStringSubmatchIndex(text, -1) {
			found[match[2*at]] = true
		}
	}
	return found
}

type rule struct {
	Packages           []string `json:"matchPackageNames"`
	Schedule           []string `json:"schedule"`
	UpdateNotScheduled *bool    `json:"updateNotScheduled"`
}

type dashboard struct {
	Enabled bool `json:"enabled"`
}

type settings struct {
	Enabled      []string  `json:"enabledManagers"`
	Age          string    `json:"minimumReleaseAge"`
	ChecksFilter string    `json:"internalChecksFilter"`
	Dashboard    dashboard `json:"dependencyDashboard"`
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

func dependabotIgnores(t *testing.T, ecosystem string) []string {
	t.Helper()
	var known struct {
		Updates []struct {
			Ecosystem string              `yaml:"package-ecosystem"`
			Ignore    []map[string]string `yaml:"ignore"`
		} `yaml:"updates"`
	}
	if err := yaml.Unmarshal([]byte(filesWithTools(t)[".github/dependabot.yml"]), &known); err != nil {
		t.Fatal(err)
	}
	for _, updates := range known.Updates {
		if updates.Ecosystem != ecosystem {
			continue
		}
		var names []string
		for _, ignored := range updates.Ignore {
			if len(ignored) != 1 || ignored["dependency-name"] == "" {
				t.Errorf("dependabot.yml ignores only some updates: %v", ignored)
			}
			names = append(names, ignored["dependency-name"])
		}
		return names
	}
	t.Fatalf("dependabot.yml has no updates for %s", ecosystem)
	return nil
}

func TestOneBotUpdatesEveryPinnedImage(t *testing.T) {
	t.Parallel()

	names := map[string]string{"golang": "go"}
	known, ignored := renovate(t), dependabotIgnores(t, "docker")
	pinned, seen := map[string]string{}, map[string]bool{}
	for path, text := range filesWithTools(t) {
		based := map[int]bool{}
		for _, image := range baseImage.FindAllStringSubmatchIndex(text, -1) {
			based[image[2]] = path == "Dockerfile"
		}
		for _, image := range pinnedImage.FindAllStringSubmatchIndex(text, -1) {
			name, tag := text[image[2]:image[3]], text[image[4]:image[7]]
			seen[name] = true
			if earlier, isKnown := pinned[name]; isKnown && earlier != tag {
				t.Errorf("%s has %s:%s, another place has %s", path, name, tag, earlier)
			}
			pinned[name] = tag

			by := slices.IndexFunc(known.Managers, func(candidate manager) bool {
				return candidate.manages(path) && candidate.versionsIn(text)[image[4]] && candidate.placesOf("currentDigest", text)[image[6]]
			})
			byDependabot := based[image[2]] && !slices.Contains(ignored, name)
			if byRenovate := by >= 0; byRenovate == byDependabot {
				t.Errorf("%s: %s is updated by Renovate: %t, by Dependabot: %t; want one of them", path, name, byRenovate, byDependabot)
			}
			if by < 0 {
				continue
			}
			want := name
			if other, isKnown := names[name]; isKnown {
				want = other
			}
			if got := known.Managers[by].Tool; got != want {
				t.Errorf("%s: Renovate updates %s as %s, want %s", path, name, got, want)
			}
		}
	}
	for _, name := range append([]string{"postgres", "gitleaks", "buildkit"}, ignored...) {
		if !seen[name] {
			t.Errorf("no pinned image is named %s", name)
		}
	}
}

func TestRenovateReadsTheAgeOfImagesFromDockerHub(t *testing.T) {
	t.Parallel()

	images := 0
	for _, known := range renovate(t).Managers {
		if known.Source != "docker" {
			continue
		}
		images++
		if host, _, _ := strings.Cut(known.Package, "/"); known.Package == "" || strings.ContainsAny(host, ".:") {
			t.Errorf("%s is looked up as %q: only Docker Hub reports when a tag was pushed, and Renovate holds an update without a date for good", known.Tool, known.Package)
		}
	}
	if images == 0 {
		t.Error("no pattern in renovate.json is for an image")
	}
}

// readsTag tells if Renovate can read the tag as a version. It asks for the date
// of a tag only then.
func (m manager) readsTag(tag string) bool {
	if m.Scheme == "" {
		return numberedTag.MatchString(tag)
	}
	expression, isExpression := strings.CutPrefix(m.Scheme, "regex:")
	return isExpression && regexp.MustCompile(expression).MatchString(tag)
}

func TestRenovateReadsTheTagOfEveryImage(t *testing.T) {
	t.Parallel()

	files, tags := filesWithTools(t), 0
	for _, known := range renovate(t).Managers {
		if known.Source != "docker" {
			continue
		}
		for path, text := range files {
			if !known.manages(path) {
				continue
			}
			places := known.versionsIn(text)
			for _, image := range pinnedImage.FindAllStringSubmatchIndex(text, -1) {
				if !places[image[4]] {
					continue
				}
				tags++
				if tag := text[image[4]:image[5]]; !known.readsTag(tag) {
					t.Errorf("%s: Renovate cannot read %s of %s as a version with versioningTemplate %q, gets no date for it and holds its updates for good", path, tag, known.Tool, known.Scheme)
				}
			}
		}
	}
	if tags == 0 {
		t.Error("no pattern in renovate.json finds the tag of an image")
	}
}

func TestReadsTag(t *testing.T) {
	t.Parallel()

	const buildx = `regex:^buildx-stable-(?<major>\d+)$`
	for name, test := range map[string]struct {
		scheme, tag string
		want        bool
	}{
		"number and variant":         {tag: "18-alpine", want: true},
		"release":                    {tag: "v8.30.1", want: true},
		"word":                       {tag: "nonroot"},
		"word before the number":     {tag: "buildx-stable-1"},
		"expression":                 {scheme: buildx, tag: "buildx-stable-1", want: true},
		"expression, other tag":      {scheme: buildx, tag: "latest"},
		"scheme the test is not for": {scheme: "loose", tag: "buildx-stable-1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := (manager{Scheme: test.scheme}).readsTag(test.tag); got != test.want {
				t.Errorf("reads %s with %q: %t, want %t", test.tag, test.scheme, got, test.want)
			}
		})
	}
}

func TestPinnedToolReadsEveryWayToPin(t *testing.T) {
	t.Parallel()

	for text, want := range map[string][]string{
		"ARG HELM_VERSION=4.3.3":             {"helm 4.3.3"},
		"syft-version: v1.57.2":              {"syft 1.57.2"},
		"cosign-release: 'v3.1.4'":           {"cosign 3.1.4"},
		`govulncheck_version := "v1.10.0"`:   {"govulncheck 1.10.0"},
		"go-version-file: go.mod":            nil,
		`version := env("A_VERSION", "1.2")`: nil,
	} {
		t.Run(text, func(t *testing.T) {
			t.Parallel()

			var got []string
			for _, found := range pinsIn(text, pinnedTool) {
				got = append(got, found.tool+" "+found.version)
			}
			if !slices.Equal(got, want) {
				t.Errorf("found %q, want %q", got, want)
			}
		})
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
					found += len(one.versionsIn(text)) + len(one.placesOf("currentDigest", text))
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

func TestRenovateListsHeldUpdatesWithoutAskingForApproval(t *testing.T) {
	t.Parallel()

	if !renovate(t).Dashboard.Enabled {
		t.Error("the dependency dashboard is off: an update that Renovate holds would show only in its log")
	}
	text, err := os.ReadFile(root + "renovate.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, setting := range []string{"dependencyDashboardApproval", "extends", "mode", "prCreation"} {
		if strings.Contains(string(text), `"`+setting+`"`) {
			t.Errorf("renovate.json sets %s: with it, Renovate could wait for a tick on the dashboard before it opens a pull request", setting)
		}
	}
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

// toolArgument finds the arguments of the Dockerfile that are the version of a tool.
var toolArgument = regexp.MustCompile(`(?m)^ARG (\w+_VERSION)=([0-9.]+)$`)

const checksumSource = "github-release-attachments"

// writtenChecksum is a checksum that Renovate finds, with the version it looks
// up for it and the text it replaces.
type writtenChecksum struct {
	versionAt int
	at        int
	text      string
}

// checksumsIn follows the strategy "recursive" of Renovate: the second pattern
// is looked for in each match of the first, and has a match of its own for each
// checksum. With another strategy Renovate would not find them.
func (m manager) checksumsIn(text string) []writtenChecksum {
	if m.Strategy != "recursive" || len(m.Versions) != 2 {
		return nil
	}
	outer, inner := regexp.MustCompile(m.Versions[0]), regexp.MustCompile(m.Versions[1])
	version, digest := outer.SubexpIndex("currentValue"), inner.SubexpIndex("currentDigest")
	if version < 0 || digest < 0 {
		return nil
	}
	var found []writtenChecksum
	for _, span := range outer.FindAllStringSubmatchIndex(text, -1) {
		for _, match := range inner.FindAllStringSubmatchIndex(text[span[0]:span[1]], -1) {
			found = append(found, writtenChecksum{versionAt: span[2*version], at: span[0] + match[2*digest], text: text[span[0]+match[0] : span[0]+match[1]]})
		}
	}
	return found
}

// usesOf returns where the lines begin that put the argument into something.
func usesOf(argument, text string) map[int]string {
	uses, at := map[int]string{}, 0
	use := regexp.MustCompile(`\$(?:\{` + argument + `\b|` + argument + `\b)`)
	for line := range strings.Lines(text) {
		if use.MatchString(line) {
			uses[at] = strings.TrimSpace(line)
		}
		at += len(line)
	}
	return uses
}

// checksumProblems returns the arguments whose checksums Renovate is asked to
// write, and what would keep it from writing all of them.
//
// The manager of the checksums has to stand before that of the version, because
// Renovate applies the updates of a branch in the reverse of the configured
// order: branchifyUpgrades puts each one in front of those before it. That is
// not documented. It was observed by running Renovate 45.57.0.
func (s settings) checksumProblems(dockerfile string) (written, problems []string) {
	complain := func(format string, values ...any) { problems = append(problems, fmt.Sprintf(format, values...)) }
	for index, known := range s.Managers {
		if known.Source != checksumSource {
			continue
		}
		if known.Release != "" {
			complain("%s: the datasource asks for the release by the current value, so extractVersionTemplate does not help it", known.Tool)
		}
		checksums := known.checksumsIn(dockerfile)
		if len(checksums) == 0 {
			complain("%s: the patterns find no checksum", known.Tool)
			continue
		}
		argument := ""
		for _, place := range toolArgument.FindAllStringSubmatchIndex(dockerfile, -1) {
			if place[4] == checksums[0].versionAt {
				argument = dockerfile[place[2]:place[3]]
			}
		}
		if argument == "" {
			complain("%s: the first pattern does not find the version of a tool", known.Tool)
			continue
		}
		written = append(written, argument)

		address := "https://github.com/" + known.repository() + "/releases/download/" + known.tagOf("${"+argument+"}") + "/"
		uses := usesOf(argument, dockerfile)
		for _, checksum := range checksums {
			delete(uses, strings.LastIndex(dockerfile[:checksum.at], "\n")+1)
			if !strings.Contains(checksum.text, " "+address) {
				complain("%s: the download is not below %s: %s", known.Tool, address, checksum.text)
			}
		}
		for _, line := range uses {
			complain("%s: Renovate would leave this line behind: %s", known.Tool, line)
		}

		version := slices.IndexFunc(s.Managers, func(candidate manager) bool {
			return candidate.Source != checksumSource && candidate.manages("Dockerfile") && candidate.versionsIn(dockerfile)[checksums[0].versionAt]
		})
		if version < 0 {
			complain("%s: no other manager updates %s itself", known.Tool, argument)
			continue
		}
		if name := s.Managers[version].Tool; name != known.Tool {
			complain("%s: the version is updated as %s, in a pull request without the checksums", known.Tool, name)
		}
		if version < index {
			complain("%s: the manager of the version stands before that of the checksums: Renovate applies the managers of a branch from last to first, still finds the old version beside the new checksum, and gives up the branch", known.Tool)
		}
	}
	return written, problems
}

func TestRenovateWritesTheChecksumsWithTheVersion(t *testing.T) {
	t.Parallel()

	dockerfile := filesWithTools(t)["Dockerfile"]
	written, problems := renovate(t).checksumProblems(dockerfile)
	for _, problem := range problems {
		t.Error(problem)
	}

	var left []string
	for _, argument := range toolArgument.FindAllStringSubmatch(dockerfile, -1) {
		if len(usesOf(argument[1], dockerfile)) > 0 && !slices.Contains(written, argument[1]) {
			left = append(left, argument[1])
		}
	}
	slices.Sort(left)
	if want := []string{"GRYPE_VERSION", "HELM_VERSION", "KUSTOMIZE_VERSION"}; !slices.Equal(left, want) {
		t.Errorf("Renovate leaves the checksums of %q behind, want %q: \"Updating the pinned tools\" in CONTRIBUTING.md and ADR 0013 name these tools", left, want)
	}
}

func TestChecksumProblemsAreFound(t *testing.T) {
	t.Parallel()

	const (
		first  = "ADD --checksum=sha256:1111111111111111111111111111111111111111111111111111111111111111 https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-a.tar.gz /uv.tar.gz\n"
		second = "ADD --checksum=sha256:2222222222222222222222222222222222222222222222222222222222222222 https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-b.tar.gz /uv.tar.gz\n"
		plain  = "ARG UV_VERSION=1.2.3\nFROM scratch AS a\nARG UV_VERSION\n" + first + "FROM scratch AS b\nARG UV_VERSION\n" + second
	)
	syft := strings.NewReplacer("astral-sh/uv", "anchore/syft", "download/${UV_VERSION}", "download/v${SYFT_VERSION}", "UV_VERSION", "SYFT_VERSION").Replace(plain)
	for name, test := range map[string]struct {
		tool       string
		dockerfile string
		change     func(version, checksums *manager)
		swap       bool
		want       string
	}{
		"nothing wrong":             {dockerfile: plain},
		"line for another platform": {dockerfile: plain + strings.ReplaceAll(first, "uv-a", "uv-c")},
		"line in another form":      {dockerfile: plain + strings.ReplaceAll(first, "ADD ", "ADD --link "), want: "leave this line behind"},
		"line without braces":       {dockerfile: plain + strings.ReplaceAll(first, "${UV_VERSION}", "$UV_VERSION"), want: "leave this line behind"},
		"line with a default":       {dockerfile: plain + strings.ReplaceAll(first, "${UV_VERSION}", "${UV_VERSION:-1}"), want: "leave this line behind"},
		"line without a checksum":   {dockerfile: plain + "ADD https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-c.tar.gz /uv.tar.gz\n", want: "leave this line behind"},
		"line on another host":      {dockerfile: plain + strings.ReplaceAll(first, "github.com", "example.org"), want: "leave this line behind"},
		"line above the version":    {dockerfile: first + plain, want: "leave this line behind"},
		"no checksum":               {dockerfile: "ARG UV_VERSION=1.2.3\n", want: "find no checksum"},
		"version first":             {dockerfile: plain, swap: true, want: "gives up the branch"},
		"another name":              {dockerfile: plain, change: func(_, checksums *manager) { checksums.Tool = "astral-sh/uv" }, want: "without the checksums"},
		"another repository":        {dockerfile: plain, change: func(_, checksums *manager) { checksums.Package = "acme/uv" }, want: "is not below https://github.com/acme/uv/"},
		"another strategy":          {dockerfile: plain, change: func(_, checksums *manager) { checksums.Strategy = "any" }, want: "find no checksum"},
		"part of the tag":           {dockerfile: plain, change: func(_, checksums *manager) { checksums.Release = "^v(?<version>.+)$" }, want: "by the current value"},
		"tag with a prefix":         {tool: "anchore/syft", dockerfile: syft},
		"prefix left out":           {tool: "anchore/syft", dockerfile: syft, change: func(_, checksums *manager) { checksums.Value = "" }, want: "is not below https://github.com/anchore/syft/releases/download/${SYFT_VERSION}/"},
		"prefix the tag lacks":      {dockerfile: plain, change: func(_, checksums *manager) { checksums.Value = "v{{{currentValue}}}" }, want: "is not below https://github.com/astral-sh/uv/releases/download/v${UV_VERSION}/"},
		"version not updated":       {dockerfile: plain, change: func(version, _ *manager) { version.Files = []string{"/^justfile$/"} }, want: "no other manager"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			tool := cmp.Or(test.tool, "uv")
			var managers []manager
			for _, known := range renovate(t).Managers {
				if known.Tool == tool {
					managers = append(managers, known)
				}
			}
			if len(managers) != 2 {
				t.Fatalf("renovate.json has %d managers for %s, want one for the version and one for the checksums", len(managers), tool)
			}
			if test.change != nil {
				test.change(&managers[1], &managers[0])
			}
			if test.swap {
				slices.Reverse(managers)
			}
			_, problems := settings{Managers: managers}.checksumProblems(test.dockerfile)
			if test.want == "" {
				if len(problems) > 0 {
					t.Errorf("found %q, want nothing", problems)
				}
				return
			}
			if len(problems) == 0 || !strings.Contains(strings.Join(problems, "\n"), test.want) {
				t.Errorf("found %q, want %q", problems, test.want)
			}
		})
	}
}

var recipe = regexp.MustCompile("(?s)\n#### Let Renovate write the checksums\n.*?\n```json\n(.*?)```\n")

func TestTheRecipeInTheDocsIsWhatRenovateIsAskedForHere(t *testing.T) {
	t.Parallel()

	text, err := os.ReadFile(root + "docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	block := recipe.FindSubmatch(text)
	if block == nil {
		t.Fatal("docs/configuration.md has no recipe for the checksums")
	}
	configured, err := os.ReadFile(root + "renovate.json")
	if err != nil {
		t.Fatal(err)
	}
	documented := fieldsOfManagers(t, block[1])
	own := slices.DeleteFunc(fieldsOfManagers(t, configured), func(fields map[string]any) bool {
		return fields["depNameTemplate"] != "uv"
	})
	if len(own) == 0 || !reflect.DeepEqual(documented, own) {
		t.Errorf("the recipe has %v, renovate.json has %v for uv", documented, own)
	}
}

// fieldsOfManagers returns every field but the description, also those that
// manager does not declare.
func fieldsOfManagers(t *testing.T, text []byte) []map[string]any {
	t.Helper()

	var known struct {
		Managers []map[string]any `json:"customManagers"`
	}
	if err := json.Unmarshal(text, &known); err != nil {
		t.Fatal(err)
	}
	for _, fields := range known.Managers {
		delete(fields, "description")
	}
	return known.Managers
}
