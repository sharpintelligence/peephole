package comment_test

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/comment"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func miseTool() facts.Update {
	update := toolUpdate()
	update.Files, update.Uses = []string{"mise.toml", "mise.lock"}, nil
	update.Tool = &facts.ToolInput{Manager: facts.Mise, Name: "quill", ReleaseTag: facts.DefaultToolTag}
	update.LockedArtifacts = make([]facts.LockedArtifact, 7)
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
