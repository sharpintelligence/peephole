package pinfix

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
)

func fixedFiles(t *testing.T) recordedFiles {
	t.Helper()
	fixed := recorded(t, "grype-0.124.0/fixed.txt")
	return recordedFiles{files: map[string][]byte{"base": fixed, "bot": fixed}}
}

func TestProposeClosesAnOpenFixWhenTheBotsCommitHasNothingToFix(t *testing.T) {
	t.Parallel()
	open := []github.ProposedPull{{Number: 48, Description: "The fix.", Open: true}}
	onOlder := github.BranchHead{Parents: []string{"older"}}
	stale := fakeBranches{exists: true, head: onOlder, pulls: open}
	for name, test := range map[string]struct {
		branches fakeBranches
		current  github.PullRequest
		unread   error
		closed   bool
		failing  bool
		reads    int
	}{
		"the bot pushed a commit that needs no fix": {branches: stale, closed: true, reads: 1},
		"the branch is lost as well":                {branches: fakeBranches{pulls: open}, closed: true, reads: 1},
		"the fix is at the bot's commit":            {branches: fakeBranches{exists: true, head: github.BranchHead{Parents: []string{pullHead}}, pulls: open}},
		"no fix was opened":                         {branches: fakeBranches{exists: true, head: onOlder}},
		"the fix was closed in the meantime":        {branches: fakeBranches{exists: true, head: onOlder, pulls: open, ignored: true}, reads: 1},
		"GitHub refuses":                            {branches: fakeBranches{exists: true, head: onOlder, pulls: open, failing: "retire"}, failing: true, reads: 1},
		"the bot pushed another commit since":       {branches: stale, current: github.PullRequest{Number: 47, Open: true, HeadSHA: "newer"}, reads: 1},
		"the bot's pull request was closed since":   {branches: stale, current: github.PullRequest{Number: 47, HeadSHA: pullHead}, reads: 1},
		"the bot's pull request is not read":        {branches: stale, unread: errors.New("down"), failing: true, reads: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			branches := test.branches
			branches.pulls = slices.Clone(branches.pulls)
			proposer := grypeProposer(t, &branches)
			proposer.Planner.Files = fixedFiles(t)
			reader := &fakeReader{pull: github.PullRequest{Number: 47, Open: true, HeadSHA: pullHead}, err: test.unread}
			if test.current.Number != 0 {
				reader.pull = test.current
			}
			proposer.Reader = reader
			outcome, err := proposer.Propose(t.Context(), grypePull())
			if (err != nil) != test.failing || outcome.Closed != test.closed || outcome.Pull.Open && test.closed || len(branches.pushed)+len(branches.opened) != 0 {
				t.Fatalf("outcome %+v, %v; pushed %v, opened %v", outcome, err, branches.pushed, branches.opened)
			}
			if reader.reads != test.reads {
				t.Fatalf("read the bot's pull request %d times, want %d", reader.reads, test.reads)
			}
			if !test.closed {
				if len(branches.retired) != 0 {
					t.Fatalf("retired %+v", branches.retired)
				}
				return
			}
			want := "#47 is now at commit `" + pullHead + "`, which leaves no checksum behind in the Dockerfiles and YAML files that it changes, so peephole closed this pull request."
			if len(branches.retired) != 1 {
				t.Fatalf("retired %+v", branches.retired)
			}
			if got := branches.retired[0]; got.branch != "agent/peephole/pins-47" || got.number != 48 || got.mark != StaleMark || !got.closed || !strings.HasPrefix(got.reason, want) {
				t.Fatalf("retired %+v", got)
			}
			again, err := proposer.Propose(t.Context(), grypePull())
			if err != nil || again.Closed || len(branches.retired) != 1 || branches.heads != 1 {
				t.Fatalf("the next poll: %+v, %v; retired %+v, read the branch %d times", again, err, branches.retired, branches.heads)
			}
		})
	}
}

func TestProposeWritesNothingWhenThePlanFailsWithoutARefusal(t *testing.T) {
	t.Parallel()
	for name, failure := range map[string]error{
		"a failure that passes":             &github.StatusError{Status: http.StatusBadGateway},
		"files not uploaded yet":            fmt.Errorf("line 3: %w", ErrNotUploaded),
		"credentials that are gone":         github.ErrCredentials,
		"a comparison GitHub does not find": fmt.Errorf("compare commits: %w", github.ErrNotFound),
		"GitHub refuses to answer":          &github.StatusError{Status: http.StatusForbidden},
		"an incomplete answer":              github.ErrIncomplete,
		"no trust root":                     fmt.Errorf("%w: %w: invented", ErrSignature, errNoTrust),
		"an error nobody listed":            errors.New("invented"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			branches := &fakeBranches{exists: true, head: github.BranchHead{Parents: []string{"older"}}, pulls: []github.ProposedPull{{Number: 48, Open: true}}}
			proposer := grypeProposer(t, branches)
			proposer.Planner.Files = recordedFiles{files: fixedFiles(t).files, err: failure}
			outcome, err := proposer.Propose(t.Context(), grypePull())
			if !errors.Is(err, failure) || outcome != (Outcome{}) || len(branches.retired)+len(branches.pushed) != 0 {
				t.Fatalf("outcome %+v, %v; retired %+v, pushed %v", outcome, err, branches.retired, branches.pushed)
			}
		})
	}
}

func TestProposeSaysThatAFileChangedInAWayThatGetsNoFix(t *testing.T) {
	t.Parallel()
	branches := &fakeBranches{exists: true, head: github.BranchHead{Parents: []string{"older"}}, pulls: []github.ProposedPull{{Number: 48, Open: true}}}
	proposer := grypeProposer(t, branches)
	files := grypeFiles(t)
	files.files["bot"] = append(files.files["bot"], "RUN true\n"...)
	proposer.Planner.Files = files
	outcome, err := proposer.Propose(t.Context(), grypePull())
	if err != nil || !outcome.Closed || outcome.Planned != NotFixable || len(branches.retired) != 1 || !branches.retired[0].closed {
		t.Fatalf("outcome %+v, %v; retired %+v", outcome, err, branches.retired)
	}
	if reason := branches.retired[0].reason; !strings.Contains(reason, "changes a Dockerfile or a YAML file in a way that gets no fix and may leave a checksum behind, so peephole closed") {
		t.Fatalf("reason = %q", reason)
	}
}

func TestProposeMarksAnOpenFixWhenTheBotsNewCommitIsRefused(t *testing.T) {
	t.Parallel()
	refusal := fmt.Errorf("Dockerfile line 57: %w: `invented` @someone", ErrMismatch)
	const start, end = "#47 is now at commit `" + pullHead + "`, for which peephole could not make a fix: ", ". This pull request was not rebuilt, so it is for an earlier commit of #47. A person decides:"
	for name, test := range map[string]struct {
		refusal   error
		parent    string
		unopened  bool
		current   github.PullRequest
		unread    error
		failing   string
		ignored   bool
		text      string
		transient bool
	}{
		"sources that disagree":                   {text: "`Dockerfile line 57: the sources disagree about the checksum: 'invented' @someone`"},
		"a file that the release lacks":           {refusal: refuse("release v2 of o/r has no file r.tgz"), text: "`release v2 of o/r has no file r.tgz`"},
		"a missing release":                       {refusal: judgementError{cause: github.ErrNotFound}, text: "`not found on GitHub`"},
		"a download that is refused":              {refusal: fmt.Errorf("download x: %w", &DownloadStatusError{Status: http.StatusForbidden}), text: "`download x: answered 403`"},
		"an address inside a network":             {refusal: fmt.Errorf("%w: 192.0.2.7:443 is not a public address", guardedhttp.ErrRefused), text: refusedAddress},
		"the fix is at the commit":                {parent: pullHead},
		"no fix was opened":                       {unopened: true},
		"the bot pushed another commit since":     {current: github.PullRequest{Number: 47, Open: true, HeadSHA: "newer"}},
		"the bot's pull request was closed since": {current: github.PullRequest{Number: 47, HeadSHA: pullHead}},
		"the fix was closed in the meantime":      {ignored: true},
		"the bot's pull request is not read":      {unread: &github.StatusError{Status: http.StatusBadGateway}, transient: true},
		"GitHub refuses the notice":               {failing: "retire", transient: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if test.refusal == nil {
				test.refusal = refusal
			}
			if test.parent == "" {
				test.parent = "older"
			}
			branches := &fakeBranches{exists: true, head: github.BranchHead{Parents: []string{test.parent}}, failing: test.failing, err: &github.StatusError{Status: http.StatusBadGateway}, ignored: test.ignored}
			if !test.unopened {
				branches.pulls = []github.ProposedPull{{Number: 48, Open: true}}
			}
			proposer := grypeProposer(t, branches)
			proposer.Planner.Files = recordedFiles{files: grypeFiles(t).files, err: test.refusal}
			if test.parent == pullHead {
				branches.pulls[0].Description = strings.Replace(grypeProposal(t, grypePull()).Body(), pullHead, "older", 1)
			}
			reader := &fakeReader{pull: github.PullRequest{Number: 47, Open: true, HeadSHA: pullHead}, err: test.unread}
			if test.current.Number != 0 {
				reader.pull = test.current
			}
			proposer.Reader = reader
			outcome, err := proposer.Propose(t.Context(), grypePull())
			if err == nil || Transient(err) != test.transient || !test.transient && !errors.Is(err, test.refusal) || outcome.Marked != (test.text != "") || outcome.Current || outcome.Closed || len(branches.pushed) != 0 {
				t.Fatalf("outcome %+v, %v; pushed %v", outcome, err, branches.pushed)
			}
			if test.text == "" {
				if len(branches.retired) != 0 {
					t.Fatalf("retired %+v", branches.retired)
				}
				return
			}
			if len(branches.retired) != 1 {
				t.Fatalf("retired %+v", branches.retired)
			}
			if got := branches.retired[0]; got.closed || got.number != 48 || got.mark != StaleMark || !strings.HasPrefix(got.reason, start+test.text+end) {
				t.Fatalf("retired %+v", got)
			}
			again, err := proposer.Propose(t.Context(), grypePull())
			later := grypePull()
			later.HeadSHA = "later"
			next, nextErr := proposer.Propose(t.Context(), later)
			if err != nil || nextErr != nil || again.Marked || next.Marked || len(branches.retired) != 1 || !next.Pull.Open {
				t.Fatalf("afterwards: %+v, %v; %+v, %v; retired %+v", again, err, next, nextErr, branches.retired)
			}
		})
	}
}

func TestProposeLeavesAFixAloneThatCarriesTheMark(t *testing.T) {
	t.Parallel()
	for name, files := range map[string]recordedFiles{"the bot's commit needs a fix": grypeFiles(t), "the bot's commit needs none": fixedFiles(t)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reopened := github.ProposedPull{Number: 48, Description: StaleMark + "\n\nA reason.\n\nThe fix.", Open: true}
			branches := &fakeBranches{exists: true, head: github.BranchHead{Parents: []string{"older"}}, pulls: []github.ProposedPull{{Number: 40}, reopened}}
			proposer := grypeProposer(t, branches)
			proposer.Planner.Files = files
			outcome, err := proposer.Propose(t.Context(), grypePull())
			if err != nil || outcome != (Outcome{Pull: reopened}) || branches.heads+len(branches.pushed)+len(branches.opened)+len(branches.retired) != 0 {
				t.Fatalf("outcome %+v, %v; branches %+v", outcome, err, branches)
			}
		})
	}
}

func TestCarried(t *testing.T) {
	t.Parallel()
	proposer := &Proposer{Planner: Planner{Prefix: "agent/peephole/"}}
	for name, test := range map[string]struct {
		branch      string
		description string
		want        int
	}{
		"a fix":                         {branch: "agent/peephole/pins-47", description: "The fix.", want: 47},
		"a fix without a description":   {branch: "agent/peephole/pins-7", want: 7},
		"the mark further down":         {branch: "agent/peephole/pins-47", description: "Quoted:\n" + StaleMark, want: 47},
		"marked":                        {branch: "agent/peephole/pins-47", description: StaleMark + "\n\nA reason."},
		"another prefix":                {branch: "agent/other/pins-47"},
		"the bot's branch":              {branch: "renovate/anchore-grype-0.x"},
		"another topic":                 {branch: "agent/peephole/notes-47"},
		"a leading zero":                {branch: "agent/peephole/pins-07"},
		"a sign":                        {branch: "agent/peephole/pins-+7"},
		"a suffix":                      {branch: "agent/peephole/pins-7x"},
		"a longer branch":               {branch: "agent/peephole/pins-7/more"},
		"a prefix before it":            {branch: "x/agent/peephole/pins-7"},
		"no number":                     {branch: "agent/peephole/pins-"},
		"zero":                          {branch: "agent/peephole/pins-0"},
		"negative":                      {branch: "agent/peephole/pins--7"},
		"larger than a number can be":   {branch: "agent/peephole/pins-99999999999999999999"},
		"another branch of the prefix":  {branch: "agent/peephole/"},
		"nothing":                       {},
		"digits that are not ASCII":     {branch: "agent/peephole/pins-４７"},
		"the mark with something first": {branch: "agent/peephole/pins-47", description: " " + StaleMark, want: 47},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			number, carried := proposer.Carried(test.branch, test.description)
			if number != test.want || carried != (test.want != 0) {
				t.Fatalf("Carried(%q) = %d, %v", test.branch, number, carried)
			}
		})
	}
}

func TestRetire(t *testing.T) {
	t.Parallel()
	left := Leftover{Repository: "acme/shop", Branch: "agent/peephole/pins-47", Number: 48, Base: "main", Carried: 47, Head: pullHead, Description: "The fix."}
	for name, test := range map[string]struct {
		change  func(left *Leftover, branches *fakeBranches)
		want    []retirement
		failing bool
	}{
		"the bot's pull request was closed": {
			change: func(*Leftover, *fakeBranches) {},
			want: []retirement{{"agent/peephole/pins-47", 48, StaleMark, "#47 was closed without being merged, so peephole closed this pull request too: it closes a fix when the pull request it carries is closed first. " +
				"If the fix is still wanted, a person can reopen it and merge it by hand.", true}},
		},
		"the bot's pull request was merged": {
			change: func(left *Leftover, _ *fakeBranches) { left.Merged = true },
			want: []retirement{{"agent/peephole/pins-47", 48, StaleMark, "#47 was merged without this pull request. What is left here is the checksums alone. " +
				"A person merges it if the base branch still has the old checksums, and closes it otherwise.", false}},
		},
		"already marked":                   {change: func(left *Leftover, _ *fakeBranches) { left.Description = StaleMark }},
		"the branch of another fix":        {change: func(left *Leftover, _ *fakeBranches) { left.Branch = "agent/peephole/pins-46" }},
		"not the branch of a fix":          {change: func(left *Leftover, _ *fakeBranches) { left.Branch = "renovate/anchore-grype-0.x" }},
		"GitHub says it is no longer open": {change: func(_ *Leftover, branches *fakeBranches) { branches.ignored = true }},
		"GitHub refuses":                   {change: func(_ *Leftover, branches *fakeBranches) { branches.failing = "retire" }, failing: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			branches, left := &fakeBranches{}, left
			test.change(&left, branches)
			retired, err := grypeProposer(t, branches).Retire(t.Context(), left)
			if (err != nil) != test.failing || retired.Written != (len(test.want) > 0) || retired.Closed != (len(test.want) > 0 && test.want[0].closed) || !slices.Equal(branches.retired, test.want) {
				t.Fatalf("retired %+v, %v; wrote %+v", retired, err, branches.retired)
			}
		})
	}
}

// mergedFiles answers for a fix on top of the bot's commit and for the base
// branch after the bot's pull request was merged.
type mergedFiles struct {
	Files
	changed    []change.File
	base       []github.TreeEntry
	compareErr error
	treeErr    error
}

func (f mergedFiles) Compare(_ context.Context, repository, base, head string) (github.Comparison, error) {
	if repository != "acme/shop" || base != pullHead || head != "fixcommit" {
		return github.Comparison{}, fmt.Errorf("compared %s %s...%s", repository, base, head)
	}
	return github.Comparison{MergeBase: pullHead, Files: f.changed}, f.compareErr
}

func (f mergedFiles) Tree(_ context.Context, repository, commit string) ([]github.TreeEntry, error) {
	if repository != "acme/shop" || commit != "basecommit" {
		return nil, fmt.Errorf("tree of %s in %s", commit, repository)
	}
	return f.base, f.treeErr
}

func TestRetireClosesTheFixOfAMergedPullRequestOnlyWhenTheBaseBranchHasItsFiles(t *testing.T) {
	t.Parallel()
	modified := func(path, sha string) change.File { return change.File{Path: path, SHA: sha, Status: "modified"} }
	entry := func(path, mode, sha string) github.TreeEntry {
		return github.TreeEntry{Path: path, Mode: mode, SHA: sha}
	}
	base := []github.TreeEntry{entry("Dockerfile", github.ModeFile, "a"), entry("role.yml", github.ModeExecutable, "b"), entry("link", "120000", "c")}
	badGateway := &github.StatusError{Status: http.StatusBadGateway}
	for name, test := range map[string]struct {
		changed    []change.File
		lost       bool
		otherBase  bool
		headErr    error
		compareErr error
		treeErr    error
		closed     bool
		failing    bool
	}{
		"the same files":                       {changed: []change.File{modified("Dockerfile", "a"), modified("role.yml", "b")}, closed: true},
		"one file differs":                     {changed: []change.File{modified("Dockerfile", "a"), modified("role.yml", "x")}},
		"a file is gone":                       {changed: []change.File{modified("gone", "a")}},
		"a link":                               {changed: []change.File{modified("link", "c")}},
		"a file that the fix adds":             {changed: []change.File{{Path: "Dockerfile", SHA: "a", Status: "added"}}},
		"a file that the fix removes":          {changed: []change.File{{Path: "gone", Status: "removed"}}},
		"a fix that changes nothing":           {},
		"the branch of the fix is gone":        {changed: []change.File{modified("Dockerfile", "a")}, lost: true},
		"the base branch is gone":              {changed: []change.File{modified("Dockerfile", "a")}, otherBase: true},
		"too many files to compare":            {changed: []change.File{modified("Dockerfile", "a")}, compareErr: github.ErrIncomplete},
		"too many files in the base branch":    {changed: []change.File{modified("Dockerfile", "a")}, treeErr: github.ErrIncomplete},
		"the branch is not read for now":       {headErr: badGateway, failing: true},
		"the fix is not compared for now":      {compareErr: badGateway, failing: true},
		"the base branch is not read for now ": {changed: []change.File{modified("Dockerfile", "a")}, treeErr: badGateway, failing: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			branches := &fakeBranches{exists: !test.lost, head: github.BranchHead{SHA: "fixcommit"}, err: test.headErr}
			if test.headErr != nil {
				branches.failing = "head"
			}
			proposer := grypeProposer(t, branches)
			proposer.Planner.Files = mergedFiles{changed: test.changed, base: base, compareErr: test.compareErr, treeErr: test.treeErr}
			left := Leftover{Repository: "acme/shop", Branch: "agent/peephole/pins-47", Number: 48, Base: "main", Carried: 47, Head: pullHead, Merged: true}
			proposer.Reader = &fakeReader{bases: map[string]string{"main": "basecommit"}}
			if test.otherBase {
				left.Base = "release"
			}
			retired, err := proposer.Retire(t.Context(), left)
			if (err != nil) != test.failing || retired != (Retired{Written: !test.failing, Closed: test.closed}) {
				t.Fatalf("retired %+v, %v", retired, err)
			}
			if test.failing {
				if len(branches.retired) != 0 {
					t.Fatalf("wrote %+v", branches.retired)
				}
				return
			}
			want := "#47 was merged without this pull request. What is left here is the checksums alone."
			if test.closed {
				want = "#47 was merged without this pull request, and the base branch already has the checksums: every file that this pull request changes on top of #47 is the same there. Nothing is left to merge, so peephole closed it."
			}
			if len(branches.retired) != 1 || branches.retired[0].closed != test.closed || !strings.HasPrefix(branches.retired[0].reason, want) {
				t.Fatalf("wrote %+v", branches.retired)
			}
		})
	}
}

func TestANoticeCannotBeWrittenByTheBotsPullRequest(t *testing.T) {
	t.Parallel()
	branches := &fakeBranches{exists: true, head: github.BranchHead{Parents: []string{"older"}}, pulls: []github.ProposedPull{{Number: 48, Open: true}}}
	proposer := grypeProposer(t, branches)
	hostile := "abc` @someone <!-- hidden -->\n# Heading [link](https://x.example) " + strings.Repeat("f", 400)
	proposer.Planner.Files = hostileFiles{recordedFiles: fixedFiles(t), head: hostile}
	proposer.Reader = &fakeReader{pull: github.PullRequest{Number: 47, Open: true, HeadSHA: hostile}}
	pull := grypePull()
	pull.HeadSHA, pull.Title = hostile, "**Title** @someone\n# Heading"
	if outcome, err := proposer.Propose(t.Context(), pull); err != nil || !outcome.Closed || len(branches.retired) != 1 {
		t.Fatalf("outcome %+v, %v", outcome, err)
	}
	reason := branches.retired[0].reason
	span := "`abc' @someone <!-- hidden --> # Heading [link](https://x.example) " + strings.Repeat("f", 200-len("abc' @someone <!-- hidden --> # Heading [link](https://x.example) ")) + "…`"
	if !strings.Contains(reason, "#47 is now at commit "+span+", which") || strings.Count(reason, "`") != 2 || strings.Contains(reason, "\n") || strings.Contains(reason, "Title") {
		t.Fatalf("reason = %q", reason)
	}
}

type hostileFiles struct {
	recordedFiles
	head string
}

func (f hostileFiles) Compare(ctx context.Context, repository, base, head string) (github.Comparison, error) {
	if head != f.head {
		return github.Comparison{}, fmt.Errorf("compared with %q", head)
	}
	return f.recordedFiles.Compare(ctx, repository, base, pullHead)
}
