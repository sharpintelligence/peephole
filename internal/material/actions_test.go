package material_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
)

const replacedCommit = "924e7c586e33d7d4bae9c14e26c5d22e2beb6e78"

func tools() facts.Update {
	return facts.Update{
		Datasource: facts.GitHubActions, Package: "acme/tools/setup", OldVersion: "v1.2.3", NewVersion: "v1.2.5", OldDigest: replacedCommit, NewDigest: "new",
		Uses: []facts.ActionUse{{Path: "ci.yml", Line: 7, Inputs: []string{"a", "b"}}, {Path: "ci.yml", Line: 9}}, Action: &facts.ActionChange{Branch: "main"},
	}
}

func publisher(t *testing.T, archive map[string]string) *fakeGitHub {
	t.Helper()
	return &fakeGitHub{archive: pack(t, archive), releases: map[string]string{"acme/tools@v1.2.4": "four", "acme/tools@v1.2.5": "five", "acme/tools@v1.2.3": "three"}}
}

func TestNotesOfAnActionComeFromItsRepository(t *testing.T) {
	t.Parallel()

	found := collect(t, publisher(t, nil), tools())
	if found.obstacles != "" || len(found.ReleaseNotes) != 2 || found.ReleaseNotes[0].Text != "five" || found.ReleaseNotes[1].Text != "four" {
		t.Errorf("obstacles %q, notes %+v", found.obstacles, found.ReleaseNotes)
	}
	incomplete := publisher(t, nil)
	delete(incomplete.releases, "acme/tools@v1.2.5")
	incomplete.extra = []string{"acme/tools@v1.2.5"}
	if found := collect(t, incomplete, tools()); !strings.Contains(found.obstacles, "no release for the new version") {
		t.Errorf("obstacles %q", found.obstacles)
	}
}

func TestLeftoversOfAnAction(t *testing.T) {
	t.Parallel()

	for text, left := range map[string]bool{
		"uses: acme/tools/other@" + replacedCommit:   true,
		"uses: acme/tools/setup@v1.2.3":              true,
		"see Acme/Tools/setup@v1.2.3, which":         true,
		"uses: acme/tools/setup@v1.2.30":             false,
		"uses: acme/tools/setup@v1.2.3-rc.1":         false,
		"uses: acme/tools/setup@v1.2.5":              false,
		"uses: acme/tools/other@v1.2.3":              false,
		"uses: mallory/acme/tools/setup@v1.2.3.beta": false,
	} {
		found := collect(t, publisher(t, map[string]string{"docs/use.md": "one\n" + text + "\n"}), tools())
		if want := "docs/use.md:2 still has the old version of acme/tools/setup"; strings.Contains(found.obstacles, want) != left || !left && found.obstacles != "" {
			t.Errorf("%q: obstacles %q", text, found.obstacles)
		}
	}
}

func TestTheReviewerLearnsWhatDiffersInAnAction(t *testing.T) {
	t.Parallel()

	update := tools()
	update.Action.Differences = []facts.ActionDifference{{Kind: facts.DefaultsChanged, Names: []string{"a: 1..2"}, Total: 1}}
	update.Action.Loads, update.Action.Movable = []string{"x/y@v1", "z"}, []string{"x/y@v1"}
	describe := func(found result) []string {
		var lines []string
		for _, content := range found.Contents {
			lines = append(lines, fmt.Sprintf("%s %v %d", content.Text, content.Names, content.Total))
		}
		return lines
	}
	const places = "action 1: it is used in 2 places here [ci.yml:7 sets a and b ci.yml:9 sets no input] 2"
	if got, want := describe(collect(t, publisher(t, nil), update)), []string{
		"action 1: 1 inputs that are not set everywhere here have another default (input: old..new) [a: 1..2] 1", places,
		"action 1: it runs 2 other actions or images [x/y@v1 z] 2", "action 1: 1 of them are not pinned to their content, so they can change at any time [x/y@v1] 1",
	}; !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got, want := describe(collect(t, publisher(t, nil), tools())), []string{"action 1: no file of its repository differs [] 0", places}; !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestPermissionsOfAChangedWorkflowAreShown(t *testing.T) {
	t.Parallel()

	gitHub := publisher(t, map[string]string{"ci.yml": "permissions:\n  contents: read\n  id-token: write\nname: x\n"})
	gitHub.files = []change.File{{Path: "ci.yml", Patch: "+x"}}
	found := collect(t, gitHub, tools())
	var lines []int
	for _, mention := range found.Mentions {
		lines = append(lines, mention.Line)
	}
	if !slices.Equal(lines, []int{1, 2, 3}) {
		t.Errorf("mentions = %+v", found.Mentions)
	}
}
