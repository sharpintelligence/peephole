package facts_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func ExampleToolInput_Tag() {
	cosign := facts.ToolInput{Action: "sigstore/cosign-installer", Input: "cosign-release", ReleaseTag: facts.DefaultToolTag}
	fmt.Println(cosign.Tag("v3.1.7"))
	fmt.Println(cosign.Tag("3.1.7"))
	// Output:
	// v3.1.7
	// v3.1.7
}

func TestTagOfAToolVersion(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		pattern, value, want string
	}{
		"a value with a v, as cosign-release has":       {facts.DefaultToolTag, "v3.1.7", "v3.1.7"},
		"a calendar version without a v":                {facts.DefaultToolTag, "2026.12.17", "v2026.12.17"},
		"the version of a linter":                       {facts.DefaultToolTag, "v2.15.0", "v2.15.0"},
		"the version of a scanner":                      {facts.DefaultToolTag, "v1.58.0", "v1.58.0"},
		"a repository whose tags have no v":             {facts.VersionMark, "v1.2.3", "1.2.3"},
		"a repository whose tags have no v, and a bare": {facts.VersionMark, "1.2.3", "1.2.3"},
		"a prefix and an ending":                        {"cli/v" + facts.VersionMark + "-final", "1.2.3", "cli/v1.2.3-final"},
		"only one v is taken away":                      {facts.DefaultToolTag, "vv1.2.3", "vv1.2.3"},
	} {
		tool := facts.ToolInput{ReleaseTag: test.pattern}
		if got := tool.Tag(test.value); got != test.want {
			t.Errorf("%s: the tag is %q, want %q", name, got, test.want)
		}
	}
}

func TestVersionInTheTagOfATool(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		pattern, tag, want string
		fits               bool
	}{
		"the default":             {facts.DefaultToolTag, "v3.1.7", "3.1.7", true},
		"no v where one belongs":  {facts.DefaultToolTag, "3.1.7", "", false},
		"only the prefix":         {facts.DefaultToolTag, "v", "", false},
		"a prefix and an ending":  {"cli/v" + facts.VersionMark + "-final", "cli/v1.2.3-final", "1.2.3", true},
		"another ending":          {"cli/v" + facts.VersionMark + "-final", "cli/v1.2.3", "", false},
		"whatever stands between": {facts.DefaultToolTag, "v3.1.7-rc.1", "3.1.7-rc.1", true},
	} {
		tool := facts.ToolInput{ReleaseTag: test.pattern}
		got, fits := tool.VersionOfTag(test.tag)
		if fits != test.fits || fits && got != test.want {
			t.Errorf("%s: the version is %q (%t), want %q (%t)", name, got, fits, test.want, test.fits)
		}
	}
	if got := (facts.ToolInput{ReleaseTag: "cli/v" + facts.VersionMark}).TagPrefix("1.2."); got != "cli/v1.2." {
		t.Errorf("tags of the line start with %q", got)
	}
}

func TestAToolVersionNamesARelease(t *testing.T) {
	t.Parallel()

	with, without := facts.Update{Datasource: facts.GitHubReleases, NewVersion: "v3.1.7"}, facts.Update{Datasource: facts.GitHubReleases, NewVersion: "3.1.7"}
	if !with.NamesRelease() || with.Line() == "" || with.Line() != without.Line() {
		t.Errorf("the lines are %q and %q, and one line was expected", with.Line(), without.Line())
	}
	if !facts.GitHubReleases.SamePackage("Sigstore/Cosign", "sigstore/cosign") {
		t.Error("the name of a repository was compared by case")
	}
}

func TestWhatALockFileAndADockerfileSayAboutATool(t *testing.T) {
	t.Parallel()

	platform := facts.LockedArtifact{Platform: "linux-x64"}
	first, second := facts.LockedArtifact{File: "web/Dockerfile", Line: 4}, facts.LockedArtifact{File: "web/Dockerfile", Line: 9}
	for name, test := range map[string]struct {
		artifacts  []facts.LockedArtifact
		dockerfile string
		platforms  []string
		lines      []string
		by         string
	}{
		"nothing":      {},
		"a lock file":  {[]facts.LockedArtifact{platform}, "", []string{"linux-x64"}, nil, "mise.lock"},
		"a Dockerfile": {[]facts.LockedArtifact{first, second}, "web/Dockerfile", nil, []string{"web/Dockerfile:4", "web/Dockerfile:9"}, "web/Dockerfile"},
		"both":         {[]facts.LockedArtifact{first, platform}, "web/Dockerfile", []string{"linux-x64"}, []string{"web/Dockerfile:4"}, "web/Dockerfile or mise.lock"},
	} {
		update := facts.Update{LockedArtifacts: test.artifacts}
		if update.Dockerfile() != test.dockerfile || !slices.Equal(update.LockedPlatforms(), test.platforms) || !slices.Equal(update.LockedLines(), test.lines) || update.LockedBy() != test.by {
			t.Errorf("%s: %q, %q, %q, %q", name, update.Dockerfile(), update.LockedPlatforms(), update.LockedLines(), update.LockedBy())
		}
	}
	if (facts.ToolInput{}).Built() || !(facts.ToolInput{Argument: "TOOL_VERSION"}).Built() {
		t.Error("a tool with an argument is not told apart")
	}
}

func TestFilesFromAnotherHostAreToldApart(t *testing.T) {
	t.Parallel()

	const released, elsewhere = "https://github.com/acme/tool/releases/download/v1.2.4/tool", "https://get.example.org/tool-1.2.4"
	gitHub := facts.LockedArtifact{File: "web/Dockerfile", Line: 4, URL: released, Checksum: "sha256:aa"}
	hosted := facts.LockedArtifact{File: "web/Dockerfile", Line: 9, URL: elsewhere, Checksum: "sha256:bb", OldChecksum: "sha256:cc"}
	locked := facts.LockedArtifact{Platform: "linux-x64", URL: elsewhere, Checksum: "sha256:bb"}
	like := facts.LockedArtifact{File: "web/Dockerfile", Line: 11, URL: "https://github.com.example.org/tool"}
	for name, test := range map[string]struct {
		artifacts []facts.LockedArtifact
		hosted    []facts.LockedArtifact
		lines     []string
		onGitHub  bool
	}{
		"nothing":                  {},
		"a lock file":              {artifacts: []facts.LockedArtifact{locked}},
		"github.com":               {artifacts: []facts.LockedArtifact{gitHub, locked}, onGitHub: true},
		"another host":             {artifacts: []facts.LockedArtifact{hosted, locked}, hosted: []facts.LockedArtifact{hosted}, lines: []string{"web/Dockerfile:9"}},
		"both":                     {artifacts: []facts.LockedArtifact{gitHub, hosted}, hosted: []facts.LockedArtifact{hosted}, lines: []string{"web/Dockerfile:9"}, onGitHub: true},
		"a name that starts alike": {artifacts: []facts.LockedArtifact{like}, hosted: []facts.LockedArtifact{like}, lines: []string{"web/Dockerfile:11"}},
	} {
		update := facts.Update{LockedArtifacts: test.artifacts}
		if !slices.Equal(update.HostedArtifacts(), test.hosted) || !slices.Equal(update.HostedLines(), test.lines) || update.OnGitHub() != test.onGitHub {
			t.Errorf("%s: %+v, %q, %t", name, update.HostedArtifacts(), update.HostedLines(), update.OnGitHub())
		}
	}
	const stored = `{"file":"web/Dockerfile","line":4,"url":"` + released + `","checksum":"sha256:aa"}`
	if encoded, err := json.Marshal(gitHub); err != nil || string(encoded) != stored {
		t.Errorf("a file of a release is stored as %s, %v", encoded, err)
	}
}
