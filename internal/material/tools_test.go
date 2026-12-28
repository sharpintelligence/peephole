package material_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/miselock/miselocktest"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const releaseWorkflow = ".github/workflows/release.yml"

func tool(old, next string) facts.Update {
	return facts.Update{
		Datasource: facts.GitHubReleases, Package: "acme/tool", OldVersion: old, NewVersion: next, Files: []string{releaseWorkflow},
		Uses: []facts.ActionUse{{Path: releaseWorkflow, Line: 9}, {Path: releaseWorkflow, Line: 14}},
		Tool: &facts.ToolInput{Action: "acme/setup-tool", Input: "tool-version", ReleaseTag: facts.DefaultToolTag},
	}
}

func toolPublisher(t *testing.T, archive map[string]string) *fakeGitHub {
	t.Helper()
	return &fakeGitHub{archive: pack(t, archive), releases: map[string]string{
		"acme/tool@v1.2.3": "three", "acme/tool@v1.2.4": "four", "acme/tool@v1.2.5": "five", "acme/tool@v1.2.6": "six", "acme/tool@v1.3.0": "next",
		"acme/cli@cli/v2.0.1": "cli one", "acme/cli@v2.0.1": "another program",
	}}
}

// TestNotesOfAToolComeFromTheRepositoryThePolicyNames reads the notes of
// every release between the two versions, by the tags that the policy's
// pattern gives.
func TestNotesOfAToolComeFromTheRepositoryThePolicyNames(t *testing.T) {
	t.Parallel()

	cli := tool("2.0.0", "2.0.1")
	cli.Package, cli.Tool = "acme/cli", &facts.ToolInput{Action: "acme/setup-cli", Input: "version", ReleaseTag: "cli/v" + facts.VersionMark}
	for name, test := range map[string]struct {
		update facts.Update
		want   []string
	}{
		"three releases, the newest first": {tool("v1.2.3", "v1.2.6"), []string{"six", "five", "four"}},
		"a value without a v":              {tool("1.2.5", "1.2.6"), []string{"six"}},
		"tags of a form of their own":      {cli, []string{"cli one"}},
	} {
		found := collect(t, toolPublisher(t, nil), test.update)
		var notes []string
		for _, note := range found.ReleaseNotes {
			notes = append(notes, note.Text)
		}
		if found.obstacles != "" || !slices.Equal(notes, test.want) {
			t.Errorf("%s: obstacles %q, notes %v", name, found.obstacles, notes)
		}
	}
}

func TestNotesOfAToolThatCannotBeComplete(t *testing.T) {
	t.Parallel()

	unlisted := tool("v1.2.3", "v1.2.4")
	unlisted.Package = "acme/elsewhere"
	for name, test := range map[string]struct {
		update facts.Update
		change func(*fakeGitHub)
		want   string
	}{
		"the new version has a tag and no release": {tool("v1.2.3", "v1.2.4"), func(f *fakeGitHub) {
			delete(f.releases, "acme/tool@v1.2.4")
			f.extra = []string{"acme/tool@v1.2.4"}
		}, "no release for the new version"},
		"a version in between has no release": {tool("v1.2.3", "v1.2.5"), func(f *fakeGitHub) {
			delete(f.releases, "acme/tool@v1.2.4")
			f.extra = []string{"acme/tool@v1.2.4"}
		}, "a version between the old and the new one has a tag and no release (acme/tool 1.2.4)"},
		"the policy no longer names the tool": {unlisted, func(*fakeGitHub) {}, "the policy no longer names the repository that releases a tool (acme/elsewhere v1.2.4)"},
		"the repository was renamed":          {tool("v1.2.3", "v1.2.4"), func(f *fakeGitHub) { f.renamed = map[string]string{"acme/tool": "acme/instrument"} }, "the repository that releases a tool has another name today (acme/tool v1.2.4)"},
		"the repository is not public":        {tool("v1.2.3", "v1.2.4"), func(f *fakeGitHub) { f.private = map[string]bool{"acme/tool": true} }, "the repository that releases a tool is not public (acme/tool v1.2.4)"},
	} {
		gitHub := toolPublisher(t, nil)
		test.change(gitHub)
		if found := collect(t, gitHub, test.update); !strings.Contains(found.obstacles, test.want) {
			t.Errorf("%s: obstacles %q", name, found.obstacles)
		}
	}
}

// TestTheReviewerLearnsWhatStandsInForTheContentOfATool has no scan of
// contents: the facts say what was compared and what nobody looked at.
func TestTheReviewerLearnsWhatStandsInForTheContentOfATool(t *testing.T) {
	t.Parallel()

	found := collect(t, toolPublisher(t, nil), tool("v1.2.3", "v1.2.4"))
	var lines []string
	for _, content := range found.Contents {
		lines = append(lines, fmt.Sprintf("%s %v %d", content.Text, content.Names, content.Total))
	}
	want := []string{
		"tool 1: its version is passed to an action as an input in 2 places here [.github/workflows/release.yml:9 as tool-version of acme/setup-tool .github/workflows/release.yml:14 as tool-version of acme/setup-tool] 2",
		"tool 1: code asked the repository that the operator names for the release with this tag, and compared the commit of the tag and the name, size and checksum of its files with what it saw of this release before; it read no file, and it did not check what the action downloads [v1.2.4] 1",
		"tool 1: of the advisories that its repository publishes about itself, the update fixes 0 and keeps 0; a repository that publishes none says nothing about the tool [] 0",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	for _, line := range lines {
		if strings.Contains(line, "image") || strings.Contains(line, "scanner") {
			t.Errorf("a tool is described as an image: %s", line)
		}
	}
}

func TestTheAdvisoriesOfAToolAreListedByWhatTheUpdateDoes(t *testing.T) {
	t.Parallel()

	update := tool("v1.2.3", "v1.2.4")
	report := &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{{
		Update: update.Key(), Fixed: []facts.Advisory{{ID: "GHSA-1"}, {ID: "GHSA-2"}}, Unchanged: []facts.Advisory{{ID: "GHSA-3"}},
	}}}
	prepared, err := newDesk(t, toolPublisher(t, nil), &fakeStore{}).Prepare(t.Context(), facts.Snapshot{Updates: []facts.Update{update}, Advisories: report})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, content := range prepared.Material.Contents[2:] {
		lines = append(lines, fmt.Sprintf("%s %v %d", content.Text, content.Names, content.Total))
	}
	want := []string{
		"tool 1: of the advisories that its repository publishes about itself, the update fixes 2 and keeps 1; a repository that publishes none says nothing about the tool [] 0",
		"tool 1: the known vulnerabilities that the update fixes [GHSA-1 GHSA-2] 2",
		"tool 1: the known vulnerabilities that the update keeps [GHSA-3] 1",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

func TestTheReviewerLearnsWhichPackagesOfAToolWereSearchedFor(t *testing.T) {
	t.Parallel()

	update := tool("v1.2.3", "v1.2.4")
	update.Tool.AdvisoryPackages = []facts.AdvisoryPackage{{Ecosystem: "go", Name: "example.org/tool"}}
	report := &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{{Update: update.Key(), Unchanged: []facts.Advisory{{ID: "GHSA-3"}}}}}
	prepared, err := newDesk(t, toolPublisher(t, nil), &fakeStore{}).Prepare(t.Context(), facts.Snapshot{Updates: []facts.Update{update}, Advisories: report})
	if err != nil {
		t.Fatal(err)
	}
	const want = "tool 1: of the advisories that its repository publishes about itself and those that GitHub's global advisory database has about the packages that the operator names for the tool, the update fixes 0 and keeps 1; a repository or a package without any says nothing about the tool"
	if found := prepared.Material.Contents[2]; found.Text != want || !slices.Equal(found.Names, []string{"go example.org/tool"}) || found.Total != 1 {
		t.Errorf("found %+v", found)
	}
}

// TestTheStepsOfAToolAreShownWithTheirJob shows the workflow around the step
// that gets the version, and a line elsewhere that still has the old one.
func TestTheStepsOfAToolAreShownWithTheirJob(t *testing.T) {
	t.Parallel()

	const workflow = "on: push\njobs:\n  build:\n    steps: [{run: make}]\n  sign:\n    permissions:\n      id-token: write\n    steps:\n      - run: make\n      - uses: acme/setup-tool@new\n        with:\n          tool-version: v1.2.4\n"
	gitHub := toolPublisher(t, crowded("tool", map[string]string{releaseWorkflow: workflow, "images/Dockerfile": "FROM scratch\nARG TOOL_VERSION=1.2.3\nRUN install acme/tool\n"}))
	gitHub.files = []change.File{{Path: releaseWorkflow, Patch: "+x"}}
	found := collect(t, gitHub, tool("v1.2.3", "v1.2.4"))
	var inWorkflow, elsewhere []int
	for _, mention := range found.Mentions {
		switch mention.Path {
		case releaseWorkflow:
			inWorkflow = append(inWorkflow, mention.Line)
		case "images/Dockerfile":
			elsewhere = append(elsewhere, mention.Line)
		}
	}
	if found.obstacles != "" || !slices.Equal(inWorkflow, []int{1, 2, 5, 6, 7, 8, 9, 10, 11, 12}) || !slices.Contains(elsewhere, 2) {
		t.Errorf("obstacles %q, lines of the workflow %v, of the Dockerfile %v", found.obstacles, inWorkflow, elsewhere)
	}
}

// TestAdvisoriesThatWereNotReadAreNoFactAboutATool leaves out the line about
// advisories when their list could not be read.
func TestAdvisoriesThatWereNotReadAreNoFactAboutATool(t *testing.T) {
	t.Parallel()

	update := tool("v1.2.3", "v1.2.4")
	reviews := &fakeStore{state: missing}
	snapshot := facts.Snapshot{Updates: []facts.Update{update}, Advisories: &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{{Update: update.Key(), Unscanned: "GitHub did not answer"}}}}
	if _, err := newDesk(t, toolPublisher(t, nil), reviews).Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil {
		t.Fatal(err)
	}
	if len(reviews.added) != 1 || len(reviews.added[0].Contents) != 2 || strings.Contains(reviews.added[0].Contents[1].Text, "advisories") {
		t.Errorf("reviews = %+v", reviews.added)
	}
}

// TestTheReviewerLearnsWhatWasComparedForAToolOfMise shows the line of
// mise.toml, and of mise.lock only what names the tool.
func TestTheReviewerLearnsWhatWasComparedForAToolOfMise(t *testing.T) {
	t.Parallel()

	quill := miselocktest.Tool{Name: "quill", Repository: "acme/tool", Version: "1.2.4"}
	anvil := miselocktest.Tool{Name: "anvil", Repository: "acme-example/anvil", Version: "3.0.0"}
	update := tool("1.2.3", "1.2.4")
	update.Files, update.Uses = []string{"mise.toml", "mise.lock"}, nil
	update.Tool = &facts.ToolInput{Manager: facts.Mise, Name: "quill", ReleaseTag: facts.DefaultToolTag}
	update.LockedArtifacts = []facts.LockedArtifact{{Platform: "linux-x64"}, {Platform: "macos-arm64"}}
	gitHub := toolPublisher(t, crowded("tool", map[string]string{"mise.toml": miselocktest.Config(anvil, quill), "mise.lock": miselocktest.Lock(anvil, quill)}))
	gitHub.files = []change.File{{Path: "mise.toml", Patch: "+x"}, {Path: "mise.lock", Patch: "+y"}}
	found := collect(t, gitHub, update)
	var lines []string
	for _, content := range found.Contents {
		lines = append(lines, fmt.Sprintf("%s %v %d", content.Text, content.Names, content.Total))
	}
	want := []string{
		"tool 1: mise.toml names its version, and mise.lock an address and a checksum for 2 platforms [linux-x64 macos-arm64] 2",
		"tool 1: code asked the repository that the operator names for the release with this tag, compared the commit of the tag and the name, size and checksum of its files with what it saw of this release before, and compared every address and checksum of mise.lock with those files as GitHub lists them; it read no file, and it did not check whether this repository installs with mise.lock [v1.2.4] 1",
	}
	if len(lines) < len(want) || !slices.Equal(lines[:len(want)], want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	var version, others bool
	for _, mention := range found.Mentions {
		version = version || mention.Path == "mise.toml" && mention.Text == "quill = \"1.2.4\""
		others = others || mention.Path == "mise.lock" && strings.Contains(mention.Text, "anvil/releases")
	}
	if found.obstacles != "" || !version || others || len(found.ReleaseNotes) != 1 {
		t.Errorf("obstacles %q, %d notes, the version is shown: %t, other tools of the lock file: %t", found.obstacles, len(found.ReleaseNotes), version, others)
	}
}

// TestTheReviewerLearnsBothPlacesOfOneTool counts the lines of the input and
// the platforms of the lock file apart, and searches mise.lock only for the tool.
func TestTheReviewerLearnsBothPlacesOfOneTool(t *testing.T) {
	t.Parallel()

	quill := miselocktest.Tool{Name: "quill", Repository: "acme/tool", Version: "1.2.4"}
	anvil := miselocktest.Tool{Name: "anvil", Repository: "acme-example/anvil", Version: "3.0.0"}
	const workflow = "on: push\njobs:\n  sign:\n    steps:\n      - uses: acme/setup-tool@new\n        with:\n          tool-version: v1.2.4\n"
	update := tool("1.2.3", "1.2.4")
	update.Files = append(update.Files, "mise.toml", "mise.lock")
	update.Tool.Manager, update.Tool.Name = facts.Mise, "quill"
	update.LockedArtifacts = []facts.LockedArtifact{{Platform: "linux-x64"}, {Platform: "macos-arm64"}, {Platform: "macos-x64"}}
	gitHub := toolPublisher(t, crowded("tool", map[string]string{releaseWorkflow: workflow, "mise.toml": miselocktest.Config(anvil, quill), "mise.lock": miselocktest.Lock(anvil, quill)}))
	gitHub.files = []change.File{{Path: releaseWorkflow, Patch: "+x"}, {Path: "mise.toml", Patch: "+y"}, {Path: "mise.lock", Patch: "+z"}}
	found := collect(t, gitHub, update)
	var lines []string
	for _, content := range found.Contents {
		lines = append(lines, fmt.Sprintf("%s %v %d", content.Text, content.Names, content.Total))
	}
	want := []string{
		"tool 1: its version is passed to an action as an input in 2 places here [.github/workflows/release.yml:9 as tool-version of acme/setup-tool .github/workflows/release.yml:14 as tool-version of acme/setup-tool] 2",
		"tool 1: mise.toml names its version, and mise.lock an address and a checksum for 3 platforms [linux-x64 macos-arm64 macos-x64] 3",
		"tool 1: code asked the repository that the operator names for the release with this tag, compared the commit of the tag and the name, size and checksum of its files with what it saw of this release before, and compared every address and checksum of mise.lock with those files as GitHub lists them; it read no file, and it did not check whether this repository installs with mise.lock, and it did not check what the action downloads [v1.2.4] 1",
		"tool 1: of the advisories that its repository publishes about itself, the update fixes 0 and keeps 0; a repository that publishes none says nothing about the tool [] 0",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	var step, version, others bool
	for _, mention := range found.Mentions {
		step = step || mention.Path == releaseWorkflow && mention.Line == 5
		version = version || mention.Path == "mise.toml" && mention.Text == "quill = \"1.2.4\""
		others = others || mention.Path == "mise.lock" && strings.Contains(mention.Text, "anvil/releases")
	}
	if found.obstacles != "" || !step || !version || others || len(found.ReleaseNotes) != 1 {
		t.Errorf("obstacles %q, %d notes, the step is shown: %t, the version: %t, other tools of the lock file: %t", found.obstacles, len(found.ReleaseNotes), step, version, others)
	}
}

// TestTheReviewerLearnsWhatWasComparedForAToolOfADockerfile has the version in
// an argument alone, and in every kind of place.
func TestTheReviewerLearnsWhatWasComparedForAToolOfADockerfile(t *testing.T) {
	t.Parallel()

	const (
		path     = "web/Dockerfile"
		content  = "ARG TOOL_VERSION=1.2.4\nFROM scratch\nARG TOOL_VERSION\nADD --checksum=sha256:aa https://github.com/acme/tool/releases/download/v${TOOL_VERSION}/tool /tool\n"
		built    = "tool 1: an argument of a Dockerfile is its version, and 1 lines there download a file of that version with a checksum beside the address [web/Dockerfile:4] 1"
		asked    = "tool 1: code asked the repository that the operator names for the release with this tag, compared the commit of the tag and the name, size and checksum of its files with what it saw of this release before, and compared every address and checksum of "
		readNone = " with those files as GitHub lists them; it read no file, and it did not check how the image is built or whether a build gives the argument another value"
	)
	alone := tool("1.2.3", "1.2.4")
	alone.Files, alone.Uses = []string{path}, nil
	alone.Tool = &facts.ToolInput{Argument: "TOOL_VERSION", ReleaseTag: facts.DefaultToolTag}
	alone.LockedArtifacts = []facts.LockedArtifact{{File: path, Line: 4}}
	hosted, both := alone, alone
	const elsewhere = "https://get.example.org/tool-1.2.4"
	hosted.LockedArtifacts = []facts.LockedArtifact{{File: path, Line: 4, URL: elsewhere}}
	both.LockedArtifacts = []facts.LockedArtifact{{File: path, Line: 3}, {File: path, Line: 4, URL: elsewhere}}
	const (
		signed     = " of these lines download from another host than github.com; code compared each checksum with the notes of the release, with the checksum files beside the download, which the release signs with a key that the operator lists, and with the file itself, which it downloaded for this and did not look into [web/Dockerfile:4] 1"
		askedOnly  = "tool 1: code asked the repository that the operator names for the release with this tag, and compared the commit of the tag and the name, size and checksum of its files with what it saw of this release before"
		lookedInto = "; it looked into no file, and it did not check how the image is built or whether a build gives the argument another value [v1.2.4] 1"
	)
	everywhere := tool("1.2.3", "1.2.4")
	everywhere.Files = append(everywhere.Files, path, "mise.toml", "mise.lock")
	everywhere.Tool.Argument, everywhere.Tool.Manager, everywhere.Tool.Name = "TOOL_VERSION", facts.Mise, "quill"
	everywhere.LockedArtifacts = []facts.LockedArtifact{{File: path, Line: 4}, {Platform: "linux-x64"}}
	for name, test := range map[string]struct {
		update facts.Update
		want   []string
	}{
		"alone":        {alone, []string{built, asked + "the downloads of this version in the Dockerfile" + readNone + " [v1.2.4] 1"}},
		"another host": {hosted, []string{built, "tool 1: 1" + signed, askedOnly + lookedInto}},
		"both hosts": {both, []string{
			"tool 1: 1" + signed, asked + "the downloads of this version from github.com in the Dockerfile with those files as GitHub lists them" + lookedInto,
		}},
		"everywhere": {everywhere, []string{
			built, "tool 1: mise.toml names its version, and mise.lock an address and a checksum for 1 platforms [linux-x64] 1",
			asked + "the downloads of this version in the Dockerfile and of mise.lock" + readNone + ", and it did not check whether this repository installs with mise.lock, and it did not check what the action downloads [v1.2.4] 1",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub := toolPublisher(t, crowded("tool", map[string]string{path: content}))
			gitHub.files = []change.File{{Path: path, Patch: "+x"}}
			found := collect(t, gitHub, test.update)
			var lines []string
			for _, content := range found.Contents {
				lines = append(lines, fmt.Sprintf("%s %v %d", content.Text, content.Names, content.Total))
			}
			for _, want := range test.want {
				if !slices.Contains(lines, want) {
					t.Errorf("%q is not in\n%s", want, strings.Join(lines, "\n"))
				}
			}
			shown := slices.ContainsFunc(found.Mentions, func(mention review.Mention) bool { return mention.Path == path && mention.Line == 1 })
			if found.obstacles != "" || !shown || len(found.ReleaseNotes) != 1 {
				t.Errorf("obstacles %q, %d notes, the version is shown: %t", found.obstacles, len(found.ReleaseNotes), shown)
			}
		})
	}
}
