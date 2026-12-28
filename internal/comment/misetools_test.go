package comment_test

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/comment"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/miselock/miselocktest"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func miseTool() facts.Update {
	update := toolUpdate()
	update.Files, update.Uses = []string{"mise.toml", "mise.lock"}, nil
	update.Tool = &facts.ToolInput{Manager: facts.Mise, Name: "quill", ReleaseTag: facts.DefaultToolTag}
	for _, platform := range miselocktest.Platforms() {
		update.LockedArtifacts = append(update.LockedArtifacts, facts.LockedArtifact{Platform: platform})
	}
	update.Release.Lock = facts.ContentMatches
	return update
}

// TestAToolOfMiseSaysWhatWasCompared renders the comment for a tool of
// mise.toml, alone and beside one that an action gets.
func TestAToolOfMiseSaysWhatWasCompared(t *testing.T) {
	t.Parallel()

	const (
		heading = "**Tool versions in mise.toml**\n\nThe policy says which repository releases each tool. peephole asked that repository for the release, compared it with what it saw of it before, and compared every address and checksum of mise.lock with the files of the release and the checksums that GitHub states for them. It did not download a file, and it did not check whether this repository installs with mise.lock or has other configuration of mise.\n\n"
		listed  = "- `acme/tool`, which is `quill` in mise.toml, for 7 platforms of mise.lock: release `v1.2.4`, with the commit of its tag and its files as peephole first saw them on 2026-05-03"
		inputs  = "**Tool versions passed to actions**"
	)
	differs, unknown := miseTool(), miseTool()
	differs.Release.Lock, unknown.Release.Lock = facts.ContentDiffers, ""
	for name, test := range map[string]struct {
		updates []facts.Update
		want    []string
		without string
	}{
		"alone":                    {[]facts.Update{miseTool()}, []string{heading, listed + "\n", "- `acme/tool`, which is `quill` in mise.toml, `1.2.3` to `1.2.4` (github-releases, patch, published 2026-05-01)\n"}, inputs},
		"another checksum":         {[]facts.Update{differs}, []string{listed + "; mise.lock names something else\n"}, inputs},
		"not compared":             {[]facts.Update{unknown}, []string{listed + "; mise.lock was not compared\n"}, inputs},
		"beside an input":          {[]facts.Update{toolUpdate(), miseTool()}, []string{inputs, heading + listed}, "mise.lock was not compared"},
		"only an input of actions": {[]facts.Update{toolUpdate()}, []string{inputs}, "mise"},
	} {
		text := comment.Render(policy.Decision{}, facts.Snapshot{Updates: test.updates}).Numbered(1)
		for _, want := range test.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s: %q is missing in\n%s", name, want, text)
			}
		}
		if strings.Contains(text, test.without) {
			t.Errorf("%s: %q is there\n%s", name, test.without, text)
		}
	}
}

// TestAToolInAnInputAndInMiseIsInBothLists says of one update what was
// compared, and what was not, in either place.
func TestAToolInAnInputAndInMiseIsInBothLists(t *testing.T) {
	t.Parallel()

	const (
		named = "- `acme/tool`, which is `quill` in mise.toml and is passed to `acme/setup-tool` as `tool-version`, "
		seen  = ": release `v1.2.4`, with the commit of its tag and its files as peephole first saw them on 2026-05-03"
	)
	for lock, said := range map[facts.ContentState]string{facts.ContentMatches: "", facts.ContentDiffers: "; mise.lock names something else", "": "; mise.lock was not compared"} {
		update := miseTool()
		update.Uses, update.Tool.Action, update.Tool.Input = toolUpdate().Uses, "acme/setup-tool", "tool-version"
		update.Release.Lock = lock
		text := comment.Render(policy.Decision{}, facts.Snapshot{Updates: []facts.Update{update}}).Numbered(1)
		for _, want := range []string{
			named + "`1.2.3` to `1.2.4` (github-releases, patch, published 2026-05-01)\n",
			"It did not check that the action downloads this release, and it did not read the files.\n\n" + named + "at `.github/workflows/ci.yml:14`, `.github/workflows/release.yml:30`" + seen + said + "\n",
			"it did not check whether this repository installs with mise.lock or has other configuration of mise.\n\n" + named + "for 7 platforms of mise.lock" + seen + said + "\n",
		} {
			if strings.Count(text, want) != 1 {
				t.Errorf("lock %q: %q is not there once in\n%s", lock, want, text)
			}
		}
	}
}

func toolOfADockerfile() facts.Update {
	update := toolUpdate()
	update.OldVersion, update.NewVersion, update.Files, update.Uses = "1.2.3", "1.2.4", []string{"web/Dockerfile"}, nil
	update.Tool = &facts.ToolInput{Argument: "TOOL_VERSION", ReleaseTag: facts.DefaultToolTag}
	update.LockedArtifacts = []facts.LockedArtifact{{File: "web/Dockerfile", Line: 12}, {File: "web/Dockerfile", Line: 17}}
	update.Release.Lock = facts.ContentMatches
	return update
}

// TestAToolOfADockerfileSaysWhatWasCompared renders the comment for a version
// in an argument, alone and for one that also stands in every other place.
func TestAToolOfADockerfileSaysWhatWasCompared(t *testing.T) {
	t.Parallel()

	const (
		heading = "**Tool versions in an ARG of a Dockerfile**\n\nThe policy says which repository releases each tool. peephole asked that repository for the release, compared it with what it saw of it before, and compared the checksum of every download that has the version in its address with the one that GitHub states for the file of the release at this address. It did not download a file. It did not check how the image is built, whether a build gets another value with --build-arg, or what a program does that reads the argument in a step of the build.\n\n"
		alone   = "- `acme/tool`, which is the argument `TOOL_VERSION` of `web/Dockerfile`, "
		all     = "- `acme/tool`, which is `quill` in mise.toml and is the argument `TOOL_VERSION` of `web/Dockerfile` and is passed to `acme/setup-tool` as `tool-version`, "
		where   = "with the checksums at `web/Dockerfile:12`, `web/Dockerfile:17`"
		seen    = ": release `v1.2.4`, with the commit of its tag and its files as peephole first saw them on 2026-05-03"

		stated    = "compared the checksum of every download that has the version in its address with "
		signed    = "those in the notes of the release and in the checksum files beside the download, which the release has to sign with a key that the configuration lists for the project, and with that of the file itself, which it downloaded for this. It did not look at what the file does. It did not check how the image is built"
		mixed     = stated + "what others say about it. For a file on github.com that is the one that GitHub states for the file of the release at this address. The checksum of a file on another host was compared with " + signed
		elsewhere = "https://get.example.org/tool-1.2.4"
	)
	hosted, both := toolOfADockerfile(), toolOfADockerfile()
	hosted.LockedArtifacts[0].URL, hosted.LockedArtifacts[1].URL, both.LockedArtifacts[1].URL = elsewhere, elsewhere, elsewhere
	everywhere := toolOfADockerfile()
	everywhere.Tool = &facts.ToolInput{Action: "acme/setup-tool", Input: "tool-version", Manager: facts.Mise, Name: "quill", Argument: "TOOL_VERSION", ReleaseTag: facts.DefaultToolTag}
	everywhere.Uses, everywhere.LockedArtifacts = toolUpdate().Uses, append(everywhere.LockedArtifacts, miseTool().LockedArtifacts...)
	lock := func(update facts.Update, state facts.ContentState) facts.Update {
		update.Release.Lock = state
		return update
	}
	for name, test := range map[string]struct {
		update facts.Update
		want   []string
	}{
		"alone":            {toolOfADockerfile(), []string{heading + alone + where + seen + "\n", alone + "`1.2.3` to `1.2.4` (github-releases, patch, published 2026-05-01)\n"}},
		"another host":     {hosted, []string{stated + signed, alone + where + seen + "\n"}},
		"both hosts":       {both, []string{mixed, alone + where + seen + "\n"}},
		"another checksum": {lock(toolOfADockerfile(), facts.ContentDiffers), []string{alone + where + seen + "; `web/Dockerfile` names something else\n"}},
		"not compared":     {lock(toolOfADockerfile(), ""), []string{alone + where + seen + "; `web/Dockerfile` was not compared\n"}},
		"everywhere": {lock(everywhere, facts.ContentDiffers), []string{
			"**Tool versions passed to actions**", "**Tool versions in mise.toml**", heading + all + where + seen + "; `web/Dockerfile` or mise.lock names something else\n", all + "for 7 platforms of mise.lock",
		}},
	} {
		text := comment.Render(policy.Decision{}, facts.Snapshot{Updates: []facts.Update{test.update}}).Numbered(1)
		for _, want := range test.want {
			if strings.Count(text, want) != 1 {
				t.Errorf("%s: %q is not there once in\n%s", name, want, text)
			}
		}
		if name == "another host" && strings.Contains(text, "GitHub states") || strings.Contains(name, "host") && strings.Contains(text, "did not download a file") {
			t.Errorf("%s: something is said that is not so\n%s", name, text)
		}
		if name == "alone" && (strings.Contains(text, "mise") || strings.Contains(text, "passed to")) {
			t.Errorf("%s: another place is named\n%s", name, text)
		}
	}
}
