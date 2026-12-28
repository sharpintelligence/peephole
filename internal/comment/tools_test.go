package comment_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/comment"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func toolUpdate() facts.Update {
	published := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	return facts.Update{
		Datasource: facts.GitHubReleases, Package: "acme/tool", OldVersion: "1.2.3", NewVersion: "1.2.4", Kind: "patch",
		Files: []string{".github/workflows/ci.yml"}, Uses: []facts.ActionUse{{Path: ".github/workflows/ci.yml", Line: 14}, {Path: ".github/workflows/release.yml", Line: 30}},
		Tool:    &facts.ToolInput{Action: "acme/setup-tool", Input: "tool-version", ReleaseTag: facts.DefaultToolTag},
		Release: facts.Release{Availability: facts.Available, Content: facts.ContentMatches, PublishedAt: &published, Sightings: facts.Sightings{FirstSeenAt: time.Date(2026, 5, 3, 9, 0, 0, 0, time.UTC)}},
	}
}

// TestAToolVersionSaysWhatWasCompared renders the comment for the version of a
// tool. It must say what stands in for content, and what nobody looked at.
func TestAToolVersionSaysWhatWasCompared(t *testing.T) {
	t.Parallel()

	tool := toolUpdate()
	scan := facts.UpdateAdvisories{Update: tool.Key(), Scanner: "advisories of the tool's own repository", Fixed: []facts.Advisory{{ID: "GHSA-1", Severity: facts.Moderate, Package: "acme/tool"}}}
	text := comment.Render(policy.Decision{}, facts.Snapshot{Updates: []facts.Update{tool}, Advisories: &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{scan}}}).Numbered(1)
	for _, want := range []string{
		"- `acme/tool` passed to `acme/setup-tool` as `tool-version` `1.2.3` to `1.2.4` (github-releases, patch, published 2026-05-01)\n",
		"**Tool versions passed to actions**\n\nThe policy says which repository releases each tool. peephole asked that repository for the release and compared it with what it saw of it before. It did not check that the action downloads this release, and it did not read the files.\n\n",
		"- `acme/tool` passed to `acme/setup-tool` as `tool-version` at `.github/workflows/ci.yml:14`, `.github/workflows/release.yml:30`: release `v1.2.4`, with the commit of its tag and its files as peephole first saw them on 2026-05-03\n",
		"**Known vulnerabilities of the tools**\n\nThe advisories that each repository publishes on GitHub were read, and GitHub's global advisory database only for the packages named below. A repository that publishes none says nothing about its tool, and neither does a package without an entry. Every new entry holds the update, whatever its severity.\n\n",
		"- `acme/tool`: 1 fixed, 0 unchanged, 0 new\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	for _, other := range []string{"image scanner", "advisory database says about the actions", "What differs in the actions"} {
		if strings.Contains(text, other) {
			t.Errorf("a tool is shown under %q:\n%s", other, text)
		}
	}
}

func TestTheSearchedPackagesOfAToolAreNamed(t *testing.T) {
	t.Parallel()

	tool, other := toolUpdate(), toolUpdate()
	other.Package = "acme/other"
	tool.Tool.AdvisoryPackages = []facts.AdvisoryPackage{{Ecosystem: "go", Name: "example.org/tool"}, {Ecosystem: "go", Name: "example.org/tool/v3"}}
	scans := []facts.UpdateAdvisories{{Update: tool.Key(), Introduced: []facts.Advisory{{ID: "GHSA-1", Severity: facts.Low, Package: "example.org/tool"}}}, {Update: other.Key()}}
	text := comment.Render(policy.Decision{}, facts.Snapshot{Updates: []facts.Update{other, tool}, Advisories: &facts.AdvisoryReport{Updates: scans}}).Numbered(1)
	for _, want := range []string{"- `acme/tool` and the global database about `go example.org/tool`, `go example.org/tool/v3`: 0 fixed, 0 unchanged, 1 new", "- `acme/other`: 0 fixed, 0 unchanged, 0 new\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
}

func TestWhatWasSeenOfAToolsRelease(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(*facts.Update)
		want   string
	}{
		"a release that is gone":  {func(u *facts.Update) { u.Release = facts.Release{Availability: facts.Missing} }, "release `v1.2.4`, which its repository did not show\n"},
		"never compared":          {func(u *facts.Update) { u.Release.FirstSeenAt = time.Time{} }, "release `v1.2.4`, which was not compared with anything\n"},
		"a release that changed":  {func(u *facts.Update) { u.Release.OtherContent = true }, "release `v1.2.4`, whose tag or files are not what peephole saw before\n"},
		"a tag of another form":   {func(u *facts.Update) { u.Tool.ReleaseTag = "cli/" + facts.VersionMark }, "release `cli/1.2.4`, with the commit"},
		"a name that is a remark": {func(u *facts.Update) { u.Tool.Input = "x` @maintainer" }, "as `x' @maintainer` at"},
		"more places than are listed": {func(u *facts.Update) {
			u.Uses = slices.Repeat(u.Uses[:1], 9)
		}, "`.github/workflows/ci.yml:14`, 3 more: release"},
		"not looked up": {func(*facts.Update) {}, "- `acme/tool` was not looked up: `GitHub did not answer`\n"},
	} {
		tool := toolUpdate()
		test.change(&tool)
		snapshot := facts.Snapshot{Updates: []facts.Update{tool}, Advisories: &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{{Update: tool.Key(), Unscanned: "GitHub did not answer"}}}}
		if text := comment.Render(policy.Decision{}, snapshot).Numbered(1); !strings.Contains(text, test.want) {
			t.Errorf("%s: %q is missing in\n%s", name, test.want, text)
		}
	}
	many := facts.Snapshot{Updates: slices.Repeat([]facts.Update{toolUpdate()}, 30), Advisories: &facts.AdvisoryReport{}}
	many.Advisories.Updates = slices.Repeat([]facts.UpdateAdvisories{{Update: toolUpdate().Key()}}, 30)
	if text := comment.Render(policy.Decision{}, many).Numbered(1); strings.Count(text, "- and 5 more\n") != 3 {
		t.Errorf("the lists are not limited:\n%s", text)
	}
}
