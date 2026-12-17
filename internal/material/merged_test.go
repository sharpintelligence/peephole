package material_test

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	oldOperator = "image: ghcr.io/acme/operator:1.2.4"
	newOperator = "image: ghcr.io/acme/operator:1.2.5"
)

type repositoryFiles = map[string]string

// merging has a branch that started at "start", its head, and a base branch
// that is now at "now".
func merging(t *testing.T, head, now repositoryFiles) (*fakeGitHub, *material.Desk, facts.Snapshot) {
	t.Helper()
	before := repositoryFiles{"a.yaml": oldOperator, "b.yaml": "b: 1"}
	gitHub, update := operator(&fakeGitHub{base: "now", start: "start", archive: pack(t, now), commits: map[string]map[string]string{"start": before, "head": head}})
	return gitHub, newDesk(t, gitHub, &fakeStore{}), facts.Snapshot{Subject: facts.Subject{HeadSHA: "head"}, BaseSHA: "start", Files: []string{"a.yaml"}, Updates: []facts.Update{update}}
}

// TestABaseThatMovedDoesNotStopTheReview is the state of nearly every pull
// request: the base branch got other commits since the bot opened it.
func TestABaseThatMovedDoesNotStopTheReview(t *testing.T) {
	t.Parallel()

	_, desk, snapshot := merging(t, repositoryFiles{"a.yaml": newOperator, "b.yaml": "b: 1"}, repositoryFiles{"a.yaml": oldOperator, "c.md": "operator is new here"})
	prepared, err := desk.Prepare(t.Context(), snapshot)
	if err != nil || prepared.Unknown != "" || len(prepared.Obstacles) != 0 {
		t.Fatalf("prepared = %+v, %v", prepared, err)
	}
	var shown []string
	for _, mention := range prepared.Bundle.Material.Mentions {
		shown = append(shown, fmt.Sprintf("%s:%d: %s", mention.Path, mention.Line, mention.Text))
	}
	if got, want := strings.Join(shown, "\n"), "a.yaml:1: "+newOperator+"\nc.md:1: operator is new here"; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestWhatAMergeContains(t *testing.T) {
	t.Parallel()

	bumped := repositoryFiles{"a.yaml": newOperator, "b.yaml": "b: 1"}
	with := func(files repositoryFiles, path, content string) repositoryFiles {
		changed := repositoryFiles{path: content}
		for name, text := range files {
			if name != path {
				changed[name] = text
			}
		}
		return changed
	}
	before := repositoryFiles{"a.yaml": oldOperator, "b.yaml": "b: 1"}
	const ends = ", so what the merge will contain is not known; it ends when the bot rebases the branch"
	for name, test := range map[string]struct {
		head, now repositoryFiles
		change    func(*fakeGitHub)
		unknown   string
		obstacles string
	}{
		"base did not move, files added": {with(bumped, "new.yaml", oldOperator), before, func(g *fakeGitHub) { g.base = "start" }, "", "new.yaml:1 still has the old version of ghcr.io/acme/operator"},
		"old pin arrived on the base":    {bumped, with(before, "c.yaml", oldOperator), nil, "", "c.yaml:1 still has the old version of ghcr.io/acme/operator"},
		"old pin left the base":          {with(bumped, "b.yaml", "b: 1"), repositoryFiles{"a.yaml": oldOperator}, nil, "", ""},
		"same file, another line":        {bumped, with(before, "a.yaml", oldOperator+"\nx: 1"), nil, "a.yaml changed on the base branch since this branch started" + ends, ""},
		"same file, same change":         {bumped, bumped, nil, "a.yaml changed on the base branch since this branch started" + ends, ""},
		"same file, gone":                {bumped, repositoryFiles{"b.yaml": "b: 1"}, nil, "a.yaml changed on the base branch since this branch started" + ends, ""},
		"same file, another mode":        {bumped, with(before, "a.yaml", github.ModeExecutable+"|"+oldOperator), nil, "a.yaml changed on the base branch since this branch started" + ends, ""},
		"only the mode changed here":     {with(before, "b.yaml", github.ModeExecutable+"|b: 1"), with(before, "b.yaml", "b: 2"), nil, "b.yaml changed on the base branch since this branch started" + ends, ""},
		"a file was added":               {with(bumped, "new.yaml", ""), with(before, "c", ""), nil, "this branch adds or removes files and the base branch has moved" + ends, ""},
		"a file was removed":             {repositoryFiles{"a.yaml": newOperator}, with(before, "c", ""), nil, "this branch adds or removes files and the base branch has moved" + ends, ""},
		"a merge on the branch":          {bumped, with(before, "c", ""), func(g *fakeGitHub) { g.merges = true }, "this branch contains a merge, so what merging it will contain is not known; it ends when the bot rebases the branch", ""},
		"a merge, but nothing to join":   {bumped, before, func(g *fakeGitHub) { g.merges, g.base = true, "start" }, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub, desk, snapshot := merging(t, test.head, test.now)
			if test.change != nil {
				test.change(gitHub)
			}
			prepared, err := desk.Prepare(t.Context(), snapshot)
			if err != nil {
				t.Fatal(err)
			}
			var obstacles []string
			for _, obstacle := range prepared.Obstacles {
				obstacles = append(obstacles, obstacle.Detail)
			}
			if prepared.Unknown != test.unknown || strings.Join(obstacles, "\n") != test.obstacles {
				t.Errorf("unknown %q, obstacles %q", prepared.Unknown, obstacles)
			}
		})
	}
}

func TestManyClashesAreCounted(t *testing.T) {
	t.Parallel()

	gitHub, desk, snapshot := merging(t, repositoryFiles{}, repositoryFiles{})
	for number := range 7 {
		name := fmt.Sprintf("f%d", number)
		for commit, content := range map[string]string{"start": "1", "head": "2"} {
			gitHub.commits[commit][name] = content
		}
	}
	gitHub.commits["head"]["a.yaml"], gitHub.commits["head"]["b.yaml"] = oldOperator, "b: 1"
	gitHub.commits["now"] = repositoryFiles{}
	prepared, err := desk.Prepare(t.Context(), snapshot)
	if err != nil || !strings.Contains(prepared.Unknown, " and 2 more changed on the base branch") || strings.Count(prepared.Unknown, "f") < 5 {
		t.Errorf("unknown %q, %v", prepared.Unknown, err)
	}
}

// comparing gives each comparison its own merge base.
type comparing struct {
	*fakeGitHub
	starts map[string]string
}

func (c comparing) Compare(_ context.Context, _, base, _ string) (github.Comparison, error) {
	return github.Comparison{MergeBase: c.starts[base], Linear: true}, nil
}

// sized has files of the given sizes, whose content is short.
type sized struct {
	*fakeGitHub
	sizes   []int64
	fetched int
}

func (s sized) Tree(context.Context, string, string) ([]github.TreeEntry, error) {
	var entries []github.TreeEntry
	for index, size := range s.sizes {
		entries = append(entries, github.TreeEntry{Path: strconv.Itoa(index), Mode: github.ModeFile, SHA: strconv.Itoa(index), Size: size})
	}
	return entries, nil
}

func (s sized) Blob(context.Context, string, string) ([]byte, error) {
	return make([]byte, s.fetched), nil
}

func TestPartsOfTheBranchThatAreAlreadyInTheBase(t *testing.T) {
	t.Parallel()

	gitHub, desk, snapshot := merging(t, repositoryFiles{"a.yaml": newOperator, "b.yaml": "b: 1"}, repositoryFiles{"a.yaml": oldOperator, "b.yaml": "b: 1"})
	desk.GitHub = comparing{gitHub, map[string]string{"start": "start", "now": "first commit of the branch"}}
	prepared, err := desk.Prepare(t.Context(), snapshot)
	if err != nil || !strings.HasPrefix(prepared.Unknown, "parts of this branch are already in the base branch") {
		t.Errorf("unknown %q, %v", prepared.Unknown, err)
	}
}

func TestAnUnknownMergeHoldsUntilTheBranchIsRebased(t *testing.T) {
	t.Parallel()

	gitHub, desk, snapshot := merging(t, repositoryFiles{"a.yaml": newOperator, "b.yaml": "b: 1"}, repositoryFiles{"a.yaml": oldOperator + "\nx: 1", "b.yaml": "b: 1"})
	reviews := &fakeStore{state: missing}
	desk.Store = reviews
	offer := func() policy.Decision {
		t.Helper()
		decision, err := desk.Offer(t.Context(), store.Lease{}, waiting, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		return decision
	}
	for range 2 {
		if decision := offer(); decision.Outcome != policy.Hold || decision.Reasons[len(decision.Reasons)-1].Code != policy.BaseChanged || len(reviews.added)+len(reviews.obstacles) != 0 {
			t.Fatalf("decision = %+v, %d reviews, obstacles %v", decision, len(reviews.added), reviews.obstacles)
		}
	}
	gitHub.start, snapshot.BaseSHA, snapshot.Subject.HeadSHA = "now", "now", "rebased"
	gitHub.commits["rebased"] = repositoryFiles{"a.yaml": newOperator + "\nx: 1", "b.yaml": "b: 1"}
	if decision := offer(); len(reviews.added) != 1 || len(decision.Reasons) != len(waiting.Reasons) {
		t.Errorf("after the rebase: %+v, %d reviews", decision, len(reviews.added))
	}
}

func TestFilesAreDownloadedOnlyOnce(t *testing.T) {
	t.Parallel()

	gitHub, desk, snapshot := merging(t, repositoryFiles{"a.yaml": newOperator, "b.yaml": "b: 1"}, repositoryFiles{"a.yaml": oldOperator, "b.yaml": "b: 1"})
	files := repositoryFiles{"a.yaml": oldOperator, "b.yaml": "b: 1"}
	move := func(number, added int) {
		t.Helper()
		gitHub.base = fmt.Sprintf("now%d", number)
		for index := range added {
			files[fmt.Sprintf("%d/%d.txt", number, index)] = fmt.Sprintf("%d of %d", index, number)
		}
		gitHub.commits[gitHub.base] = repositoryFiles{}
		for path, content := range files {
			gitHub.commits[gitHub.base][path] = content
		}
		gitHub.archive = pack(t, files)
		if _, err := desk.Prepare(t.Context(), snapshot); err != nil {
			t.Fatal(err)
		}
	}
	for number, step := range []struct{ added, archives, blobs int }{{0, 1, 1}, {0, 1, 1}, {20, 1, 21}, {29, 1, 50}, {1, 2, 51}, {51, 3, 52}} {
		move(number, step.added)
		if gitHub.archives != step.archives || gitHub.blobs != step.blobs {
			t.Errorf("step %d: %d archives and %d files, want %d and %d", number, gitHub.archives, gitHub.blobs, step.archives, step.blobs)
		}
	}
	snapshot.Subject.Repository = "acme/other"
	if _, err := desk.Prepare(t.Context(), snapshot); err != nil || gitHub.archives != 4 {
		t.Errorf("another repository: %d archives, %v", gitHub.archives, err)
	}
}

// TestAnArchiveThatChangesFilesIsNotBelieved has git convert line ends, or leave
// files out, when it packs the archive.
func TestAnArchiveThatChangesFilesIsNotBelieved(t *testing.T) {
	t.Parallel()

	gitHub, desk, snapshot := merging(t, repositoryFiles{"a.yaml": newOperator, "b.yaml": "b: 1"}, repositoryFiles{"c.yaml": "nothing", "d.yaml": "x\r\n"})
	gitHub.commits["now"] = repositoryFiles{"a.yaml": oldOperator, "c.yaml": oldOperator, "d.yaml": oldOperator, "e.yaml": oldOperator}
	prepared, err := desk.Prepare(t.Context(), snapshot)
	if err != nil || len(prepared.Obstacles) != 3 {
		t.Errorf("obstacles = %+v, %v", prepared.Obstacles, err)
	}
}

func TestLimitsOfTheSearch(t *testing.T) {
	t.Parallel()

	head := repositoryFiles{"a.yaml": newOperator, "b.yaml": "b: 1"}
	many := repositoryFiles{"a.yaml": oldOperator}
	for number := range 300 {
		many[strconv.Itoa(number)] = fmt.Sprint("file ", number)
	}
	gitHub, desk, snapshot := merging(t, head, repositoryFiles{})
	gitHub.commits["now"] = many
	if prepared, err := desk.Prepare(t.Context(), snapshot); err != nil || len(prepared.Obstacles) != 1 || !strings.Contains(prepared.Obstacles[0].Detail, "could not be read") {
		t.Errorf("more than 300 files to fetch: %+v, %v", prepared.Obstacles, err)
	}
	delete(many, "0")
	if prepared, err := desk.Prepare(t.Context(), snapshot); err != nil || len(prepared.Obstacles) != 1 {
		t.Errorf("a commit is read again: %+v, %v", prepared.Obstacles, err)
	}
	if gitHub.archives != 1 {
		t.Errorf("the same archive was read %d times", gitHub.archives)
	}
	gitHub.base, gitHub.commits["next"] = "next", many
	if prepared, err := desk.Prepare(t.Context(), snapshot); err != nil || len(prepared.Obstacles) != 0 {
		t.Errorf("300 files to fetch: %+v, %v", prepared.Obstacles, err)
	}
	delete(many, "1")
	many["new"] = "new"
	gitHub.base, gitHub.commits["last"] = "last", many
	if prepared, err := desk.Prepare(t.Context(), snapshot); err != nil || len(prepared.Obstacles) != 0 {
		t.Errorf("files that are no longer there take up room: %+v, %v", prepared.Obstacles, err)
	}
}

func TestHugeRepositories(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		sizes   []int64
		fetched int
		want    string
	}{
		"a large file":      {[]int64{16<<20 + 1}, 1, "a file is too large to search (0)"},
		"large in all":      {make([]int64, 65), 1, "the repository is too large to search"},
		"just possible":     {[]int64{16 << 20}, 16 << 20, ""},
		"too much to fetch": {make([]int64, 3), 11 << 20, "the repository is too large to search"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub, desk, snapshot := merging(t, repositoryFiles{}, repositoryFiles{})
			snapshot.BaseSHA, gitHub.base, gitHub.start, snapshot.Files = "now", "now", "now", nil
			sizes := test.sizes
			for index := range sizes {
				if sizes[index] == 0 {
					sizes[index] = 16 << 20
				}
			}
			desk.GitHub = sized{gitHub, sizes, test.fetched}
			prepared, err := desk.Prepare(t.Context(), snapshot)
			var details []string
			for _, obstacle := range prepared.Obstacles {
				details = append(details, obstacle.Detail)
			}
			got := strings.Join(details, "\n")
			if err != nil || (test.want == "") != (got == "") || !strings.Contains(got, test.want) {
				t.Errorf("obstacles %q, %v", got, err)
			}
		})
	}
}

func TestAnotherPullRequestMakesRoomForItsFiles(t *testing.T) {
	t.Parallel()

	many := repositoryFiles{"a.yaml": oldOperator, "b.yaml": "b: 1"}
	for number := range 297 {
		many[strconv.Itoa(number)] = fmt.Sprint("file ", number)
	}
	gitHub, desk, snapshot := merging(t, repositoryFiles{"a.yaml": newOperator, "b.yaml": "b: 1"}, repositoryFiles{})
	gitHub.commits["now"], gitHub.commits["other head"] = many, repositoryFiles{"a.yaml": newOperator + "\n", "b.yaml": "b: 2"}
	for _, head := range []string{"head", "other head", "head"} {
		snapshot.Subject.HeadSHA = head
		if prepared, err := desk.Prepare(t.Context(), snapshot); err != nil || len(prepared.Obstacles) != 0 {
			t.Errorf("%s: %+v, %v", head, prepared.Obstacles, err)
		}
	}
}

func TestEveryFileIsReportedOnceAndInOrder(t *testing.T) {
	t.Parallel()

	now, want := repositoryFiles{"a.yaml": oldOperator, "b.yaml": "b: 1", "link": "120000|" + oldOperator}, []string{}
	for number := range 9 {
		name := fmt.Sprintf("%d.sops.yaml", number)
		now[name] = "uses acme/operator"
		want = append(want, "the repository lines: a file that mentions an update may hold secrets and is not shown ("+name+")")
	}
	_, desk, snapshot := merging(t, repositoryFiles{"a.yaml": newOperator, "b.yaml": "b: 1"}, now)
	prepared, err := desk.Prepare(t.Context(), snapshot)
	var got []string
	for _, obstacle := range prepared.Obstacles {
		got = append(got, obstacle.Detail)
	}
	if err != nil || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\n%v", strings.Join(got, "\n"), err)
	}
}
