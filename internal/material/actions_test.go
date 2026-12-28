package material_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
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

func TestNotesOfAnActionThatCannotBeRead(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(*facts.Update, *fakeGitHub)
		want   string
	}{
		"the repository was renamed":   {func(_ *facts.Update, f *fakeGitHub) { f.renamed = map[string]string{"acme/tools": "acme/instruments"} }, "the repository that releases an action has another name today (acme/tools/setup v1.2.5)"},
		"the repository is not public": {func(_ *facts.Update, f *fakeGitHub) { f.private = map[string]bool{"acme/tools": true} }, "the repository that releases an action is not public (acme/tools/setup v1.2.5)"},
		"the name has no repository":   {func(u *facts.Update, _ *fakeGitHub) { u.Package = "acme" }, "the name of an action does not say which repository releases it (acme v1.2.5)"},
		"the tag has no version":       {func(u *facts.Update, _ *fakeGitHub) { u.NewVersion = "stable" }, "the version of an action cannot be read from its tag (acme/tools/setup stable)"},
	} {
		update, gitHub := tools(), publisher(t, nil)
		test.change(&update, gitHub)
		found := collect(t, gitHub, update)
		if !strings.Contains(found.obstacles, test.want) || strings.Contains(found.obstacles, "image") || strings.Contains(found.obstacles, "release_sources") {
			t.Errorf("%s: obstacles %q", name, found.obstacles)
		}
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
	update.Action.Differences = []facts.ActionDifference{{Kind: facts.InputsAdded, Names: []string{"c"}, Total: 1}, {Kind: facts.InputsRepeatDefaults, Names: []string{"d"}, Total: 1}, {Kind: facts.DefaultsNarrowed, Names: []string{"e"}, Total: 1}}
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
		"action 1: 1 inputs are new, and none has to be set [c] 1", "action 1: 1 new inputs default to what another input was handed before, or to nothing [d] 1",
		"action 1: 1 inputs default to what they did before, or to nothing [e] 1", places,
		"action 1: it runs 2 other actions or images [x/y@v1 z] 2", "action 1: 1 of them are not pinned to their content, so they can change at any time [x/y@v1] 1",
	}; !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got, want := describe(collect(t, publisher(t, nil), tools())), []string{"action 1: no file of its repository differs [] 0", places}; !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func shownLines(found result) []int {
	var lines []int
	for _, mention := range found.Mentions {
		lines = append(lines, mention.Line)
	}
	return lines
}

// TestPermissionsAreShownWithTheirJob has a permission of another job, which
// says nothing about the one that uses the action.
func TestPermissionsAreShownWithTheirJob(t *testing.T) {
	t.Parallel()

	const workflow = "permissions:\n  contents: none\njobs:\n  publish:\n    permissions:\n      id-token: write\n    steps: [{run: make}]\n  test:\n    permissions:\n      contents: read\n    steps:\n      - run: make\n      - uses: acme/tools/setup@new # v1.2.5\n"
	gitHub := publisher(t, crowded("setup", map[string]string{"ci.yml": workflow}))
	gitHub.files = []change.File{{Path: "ci.yml", Patch: "+x"}}
	update := tools()
	update.Files = []string{"ci.yml"}
	if got := shownLines(collect(t, gitHub, update)); !slices.Equal(got, []int{1, 2, 3, 8, 9, 10, 11, 13}) {
		t.Errorf("lines = %v", got)
	}
}

func TestALongJobIsAGap(t *testing.T) {
	t.Parallel()

	for count, gap := range map[int]bool{290: false, 310: true} {
		gitHub := publisher(t, map[string]string{"ci.yml": "jobs:\n  test:\n    env:\n" + strings.Repeat("      A: x\n", count) + "    steps:\n      - uses: acme/tools/setup@new\n"})
		gitHub.files = []change.File{{Path: "ci.yml", Patch: "+x"}}
		update := tools()
		update.Files = []string{"ci.yml"}
		if found := collect(t, gitHub, update); (found.obstacles != "") != gap {
			t.Errorf("%d lines: obstacles %q", count, found.obstacles)
		}
	}
}

// TestEveryLineOfAWorkflowStandsUnderItsJob has lines of a later job, which
// would look like lines of the job that uses the action.
func TestEveryLineOfAWorkflowStandsUnderItsJob(t *testing.T) {
	t.Parallel()

	const path = ".github/workflows/ci.yml"
	const start = "jobs:\n  test:\n    permissions:\n      contents: read\n    steps:\n      - uses: acme/tools/setup@new # v1.2.5\n  publish:\n"
	for name, test := range map[string]struct {
		job  string
		want []int
	}{
		"commented permission":        {"    needs: test\n    permissions:\n      packages: none\n      id-token: write # for publishing\n    steps: []\n", []int{1, 2, 3, 4, 5, 6, 7, 9, 11}},
		"runs-on with a number":       {"    needs: test\n    runs-on: ubuntu-22.04\n", []int{1, 2, 3, 4, 5, 6, 7, 9}},
		"another version, in a block": {"    permissions:\n      id-token: write\n      packages: none\n      actions: none\n      pages: none\n    steps:\n      - uses: acme/tools/setup@v1\n", []int{1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 13, 14}},
		"matrix.include":              {"    strategy:\n      matrix:\n        include:\n          - os: linux\n            arch: arm64\n            go: 1.27.5\n          - os: mac\n", []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13}},
		"nothing to show":             {"    needs: test\n    steps: []\n", []int{1, 2, 3, 4, 5, 6}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub := publisher(t, crowded("setup", map[string]string{path: start + test.job}))
			gitHub.files = []change.File{{Path: path, Patch: "+x"}}
			update := tools()
			update.Files = []string{path}
			found := collect(t, gitHub, update)
			if got := slices.DeleteFunc(shownLines(found), func(line int) bool { return line > strings.Count(start+test.job, "\n") }); !slices.Equal(got, test.want) {
				t.Errorf("lines = %v, want %v, obstacles %q", got, test.want, found.obstacles)
			}
		})
	}
}

// TestANextStepIsNotPartOfTheOneBefore has a commented value in the step after
// the one that uses the action.
func TestANextStepIsNotPartOfTheOneBefore(t *testing.T) {
	t.Parallel()

	const path = ".github/workflows/ci.yml"
	const workflow = "jobs:\n  test:\n    steps:\n      - name: Setup\n        uses: acme/tools/setup@new # v1.2.5\n        with:\n          fast: true\n      - name: Other\n        uses: acme/cache@main\n        with:\n          store: redis # shared\n      -\n        name: Last\n        env:\n          a: 1 # one\n"
	gitHub := publisher(t, crowded("setup", map[string]string{path: workflow}))
	gitHub.files = []change.File{{Path: path, Patch: "+x"}}
	update := tools()
	update.Files = []string{path}
	if got := shownLines(collect(t, gitHub, update)); !slices.Equal(got, []int{1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 14, 15}) {
		t.Errorf("lines = %v", got)
	}
}

func TestALineOfAnotherWorkflowStandsUnderItsJobToo(t *testing.T) {
	t.Parallel()

	gitHub := publisher(t, crowded("setup", map[string]string{".github/workflows/other.yml": "on: push\njobs:\n  a:\n    env:\n      X: 1\n      Y: 1\n      Z: 1\n      W: 1\n    steps:\n      - run: one\n      - run: two\n      - uses: acme/tools/setup@v1\n"}))
	if got := shownLines(collect(t, gitHub, tools())); !slices.Equal(got, []int{2, 3, 9, 10, 11, 12, 13}) {
		t.Errorf("lines = %v", got)
	}
}

func TestAParagraphOfAWorkflowStandsUnderItsJob(t *testing.T) {
	t.Parallel()

	gitHub := publisher(t, crowded("setup", map[string]string{".github/workflows/other.yml": "on: push\njobs:\n  a:\n    env:\n" + strings.Repeat("      X: 1\n", 44) + "    steps:\n      - uses: acme/tools/setup@v1\n"}))
	var lines []int
	for _, line := range collect(t, gitHub, tools()).OtherLines {
		if line.Path != "docs/many.md" {
			lines = append(lines, line.Line)
		}
	}
	want := []int{2, 3, 4}
	for line := 10; line <= 50; line++ {
		want = append(want, line)
	}
	if !slices.Equal(lines, want) {
		t.Errorf("lines = %v", lines)
	}
}

func TestAStepThatStartsWithADashOnItsOwnLine(t *testing.T) {
	t.Parallel()

	const path = ".github/workflows/ci.yml"
	gitHub := publisher(t, crowded("setup", map[string]string{path: "jobs:\n  test:\n    steps:\n      - run: make\n      -\n        uses: acme/tools/setup@new # v1.2.5\n"}))
	gitHub.files = []change.File{{Path: path, Patch: "+x"}}
	update := tools()
	update.Files, update.OldVersion = []string{path}, "v1.2.4"
	if got := shownLines(collect(t, gitHub, update)); !slices.Equal(got, []int{1, 2, 3, 5, 6}) {
		t.Errorf("lines = %v", got)
	}
}

func attestInside() facts.Update {
	return facts.Update{
		Datasource: facts.GitHubActions, Package: "acme/attest", OldVersion: "v2.0.0", NewVersion: "v2.0.1", OldDigest: "0f1e2d3c4b5a69788796a5b4c3d2e1f001234567", NewDigest: "inner",
		Files: []string{"ci.yml"}, Action: &facts.ActionChange{Branch: "main"}, Inside: &facts.InnerUse{Action: "acme/tools/setup", Commit: "new", Step: 2, Line: 14, Inputs: []string{"push", "subject-path"}},
	}
}

// TestAnActionInsideAnotherLeavesNothingBehindHere has files that name the
// inner action with its old tag and its old commit. Only an update that the
// repository's own files make has to move them.
func TestAnActionInsideAnotherLeavesNothingBehindHere(t *testing.T) {
	t.Parallel()

	archive := map[string]string{"ci.yml": "steps:\n  - uses: acme/tools/setup@new # v1.2.5\n", "other.yml": "steps:\n  - uses: acme/attest@0f1e2d3c4b5a69788796a5b4c3d2e1f001234567 # v2.0.0\n", "docs/use.md": "see acme/attest@v2.0.0\n"}
	releases := func(t *testing.T) *fakeGitHub {
		t.Helper()
		gitHub := publisher(t, archive)
		gitHub.releases["acme/attest@v2.0.1"], gitHub.releases["acme/attest@v2.0.0"] = "inner notes", "old"
		gitHub.files = []change.File{{Path: "ci.yml", Patch: "+x"}}
		return gitHub
	}
	outer := tools()
	outer.Files = []string{"ci.yml"}
	found := collect(t, releases(t), outer, attestInside())
	if found.obstacles != "" || slices.ContainsFunc(found.Mentions, func(mention review.Mention) bool { return mention.Path != "ci.yml" }) {
		t.Errorf("obstacles %q, mentions %+v", found.obstacles, found.Mentions)
	}
	if index := slices.IndexFunc(found.ReleaseNotes, func(note review.ReleaseNote) bool { return note.Package == "acme/attest" }); index < 0 || found.ReleaseNotes[index].Text != "inner notes" {
		t.Errorf("notes = %+v", found.ReleaseNotes)
	}
	var contents []string
	for _, content := range found.Contents {
		contents = append(contents, fmt.Sprintf("%s %v %d", content.Text, content.Names, content.Total))
	}
	if want := []string{
		"action 1: no file of its repository differs [] 0", "action 1: it is used in 2 places here [ci.yml:7 sets a and b ci.yml:9 sets no input] 2",
		"action 2: no file of its repository differs [] 0", "action 2: no file here names it; another action of this update runs it in 1 of its own steps [step 3 of acme/tools/setup sets push and subject-path] 1",
	}; !slices.Equal(contents, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(contents, "\n"), strings.Join(want, "\n"))
	}
	twice := attestInside()
	twice.AlsoInside = []facts.InnerUse{{Action: "acme/other", Step: 0, Inputs: []string{"push"}}, {Action: "acme/third", Step: 4}}
	further := collect(t, releases(t), outer, twice).Contents
	if last := further[len(further)-1]; last.Text != "action 2: 2 further steps of other actions of this update run it as well" || !slices.Equal(last.Names, []string{"step 1 of acme/other sets push", "step 5 of acme/third sets no input"}) || last.Total != 2 {
		t.Errorf("further steps = %+v", last)
	}
	named := attestInside()
	named.Inside = nil
	if found := collect(t, releases(t), outer, named); !strings.Contains(found.obstacles, "other.yml:2 still has the old version of acme/attest") || !strings.Contains(found.obstacles, "docs/use.md:1 still has the old version of acme/attest") {
		t.Errorf("an update of the repository's own files: obstacles %q", found.obstacles)
	}
}

// TestAnActionInsideAnotherIsNeverDroppedInSilence has more updates than
// release notes are fetched for.
func TestAnActionInsideAnotherIsNeverDroppedInSilence(t *testing.T) {
	t.Parallel()

	updates := slices.Repeat([]facts.Update{tools()}, 20)
	gitHub := publisher(t, nil)
	gitHub.releases["acme/attest@v2.0.1"] = "inner notes"
	if found := collect(t, gitHub, append(updates, attestInside())...); !strings.Contains(found.obstacles, "too many updates to fetch release notes for all of them (acme/attest v2.0.1)") {
		t.Errorf("obstacles %q", found.obstacles)
	}
}
