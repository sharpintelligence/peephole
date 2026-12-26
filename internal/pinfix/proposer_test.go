package pinfix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guard"
)

type fakeBranches struct {
	head    github.BranchHead
	exists  bool
	pulls   []github.ProposedPull
	failing string
	err     error

	pushed  []string
	replace bool
	files   []github.NewFile
	message string
	opened  []string
	body    string

	heads   int
	retired []retirement
	ignored bool

	described []description
}

type description struct {
	branch string
	number int
	mark   string
	title  string
	body   string
}

type retirement struct {
	branch string
	number int
	mark   string
	reason string
	closed bool
}

func (b *fakeBranches) fail(step string) error {
	if b.failing != step {
		return nil
	}
	if b.err != nil {
		return b.err
	}
	return errors.New(step + " failed")
}

func (b *fakeBranches) Retire(_ context.Context, _, branch string, number int, mark, reason string, closed bool) (bool, error) {
	if err := b.fail("retire"); err != nil {
		return false, err
	}
	if b.ignored {
		return false, nil
	}
	b.retired = append(b.retired, retirement{branch, number, mark, reason, closed})
	for index := range b.pulls {
		if b.pulls[index].Number == number {
			b.pulls[index].Description, b.pulls[index].Open = mark+"\n\n"+reason, !closed
		}
	}
	return true, nil
}

func (b *fakeBranches) Describe(_ context.Context, _, branch string, number int, mark, title, body string) (bool, error) {
	if err := b.fail("describe"); err != nil {
		return false, err
	}
	if b.ignored {
		return false, nil
	}
	b.described = append(b.described, description{branch, number, mark, title, body})
	for index := range b.pulls {
		if b.pulls[index].Number == number {
			b.pulls[index].Title, b.pulls[index].Description = title, body
		}
	}
	return true, nil
}

func (b *fakeBranches) Head(context.Context, string, string) (github.BranchHead, bool, error) {
	b.heads++
	return b.head, b.exists, b.fail("head")
}

func (b *fakeBranches) Pulls(context.Context, string, string) ([]github.ProposedPull, error) {
	return b.pulls, b.fail("pulls")
}

func (b *fakeBranches) Push(_ context.Context, _, branch, parent string, files []github.NewFile, message string, replace bool) (string, error) {
	if err := b.fail("push"); err != nil {
		return "", err
	}
	b.pushed, b.files, b.message, b.replace = append(b.pushed, branch+"@"+parent), files, message, replace
	b.head, b.exists = github.BranchHead{Parents: []string{parent}}, true
	return "fixcommit", nil
}

func (b *fakeBranches) Open(_ context.Context, _, branch, base, title, body string) (github.ProposedPull, error) {
	if err := b.fail("open"); err != nil {
		return github.ProposedPull{}, err
	}
	b.opened, b.body = append(b.opened, branch+"->"+base+": "+title), body
	return github.ProposedPull{Number: 48, URL: "https://github.com/acme/shop/pull/48", Open: true}, nil
}

type fakeReader struct {
	pull  github.PullRequest
	bases map[string]string
	err   error
	reads int
}

func (r *fakeReader) PullRequest(_ context.Context, repository string, number int) (github.PullRequest, error) {
	r.reads++
	if repository != "acme/shop" || number != r.pull.Number {
		return github.PullRequest{}, fmt.Errorf("read %s#%d", repository, number)
	}
	return r.pull, r.err
}

func (r *fakeReader) BranchHead(_ context.Context, repository, branch string) (string, error) {
	commit, found := r.bases[branch]
	if repository != "acme/shop" || !found {
		return "", fmt.Errorf("read branch %s of %s: %w", branch, repository, github.ErrNotFound)
	}
	return commit, nil
}

func grypeProposer(t *testing.T, branches *fakeBranches) *Proposer {
	t.Helper()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	return &Proposer{
		Planner: Planner{Files: grypeFiles(t), Resolver: grypeResolver(t), Prefix: "agent/peephole/"}, Branches: branches,
		Reader: &fakeReader{pull: github.PullRequest{Number: 47, Open: true, HeadSHA: pullHead}},
		Now:    func() time.Time { return now },
	}
}

func TestProposeOpensAPullRequestBesideTheBots(t *testing.T) {
	t.Parallel()
	branches := &fakeBranches{}
	outcome, err := grypeProposer(t, branches).Propose(t.Context(), grypePull())
	if err != nil || !outcome.Opened || !outcome.Current || outcome.Pushed != "fixcommit" || outcome.Pull.Number != 48 {
		t.Fatalf("outcome = %+v, %v", outcome, err)
	}
	if len(branches.pushed) != 1 || branches.pushed[0] != "agent/peephole/pins-47@"+pullHead || branches.replace {
		t.Fatalf("pushed %v, replace %v", branches.pushed, branches.replace)
	}
	if len(branches.files) != 1 || string(branches.files[0].Content) != string(recorded(t, "grype-0.124.0/fixed.txt")) || branches.files[0].Mode != github.ModeFile {
		t.Fatalf("files = %+v", branches.files)
	}
	want := "agent/peephole/pins-47->main: Update dependency anchore/grype to v0.124.0, with its checksums"
	if len(branches.opened) != 1 || branches.opened[0] != want {
		t.Fatalf("opened %v", branches.opened)
	}
	if !strings.HasPrefix(branches.message, "Pin the checksums of GRYPE_VERSION 0.124.0\n\n") || !strings.Contains(branches.message, "release.yaml@refs/heads/main") {
		t.Fatalf("message = %q", branches.message)
	}
}

func TestProposeKeepsAnOpenFixAtTheBotsCommit(t *testing.T) {
	t.Parallel()
	open := []github.ProposedPull{{Number: 48, Open: true}}
	for name, test := range map[string]struct {
		branches fakeBranches
		pushed   bool
		replace  bool
		opened   bool
		ended    bool
	}{
		"up to date":                {branches: fakeBranches{exists: true, head: github.BranchHead{Parents: []string{pullHead}}, pulls: open}},
		"the bot pushed again":      {branches: fakeBranches{exists: true, head: github.BranchHead{Parents: []string{"older"}}, pulls: open}, pushed: true, replace: true},
		"the branch lost":           {branches: fakeBranches{pulls: open}, pushed: true},
		"pushed but never opened":   {branches: fakeBranches{exists: true, head: github.BranchHead{Parents: []string{pullHead}}}, pushed: true, replace: true, opened: true},
		"closed by a person":        {branches: fakeBranches{pulls: []github.ProposedPull{{Number: 48}}}, ended: true},
		"merged":                    {branches: fakeBranches{pulls: []github.ProposedPull{{Number: 48, Merged: true}}}, ended: true},
		"a merge commit on the fix": {branches: fakeBranches{exists: true, head: github.BranchHead{Parents: []string{pullHead, "other"}}, pulls: open}, pushed: true, replace: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			branches := test.branches
			branches.pulls = slices.Clone(branches.pulls)
			outcome, err := grypeProposer(t, &branches).Propose(t.Context(), grypePull())
			if err != nil || (len(branches.pushed) == 1) != test.pushed || branches.replace != test.replace || (len(branches.opened) == 1) != test.opened || outcome.Opened != test.opened || outcome.Current == test.ended {
				t.Fatalf("outcome %+v, %v; pushed %v replace %v opened %v", outcome, err, branches.pushed, branches.replace, branches.opened)
			}
		})
	}
}

func grypeProposal(t *testing.T, pull Pull) Proposal {
	t.Helper()
	proposal, planned, err := grypeProposer(t, &fakeBranches{}).Planner.Plan(t.Context(), pull)
	if err != nil || planned != Fixable {
		t.Fatalf("planned %v, %v", planned, err)
	}
	return proposal
}

func TestProposeDescribesTheCommitItCarries(t *testing.T) {
	t.Parallel()
	proposal := grypeProposal(t, grypePull())
	previous := proposal
	previous.Pull.HeadSHA, previous.Pull.Title = "older", "Update dependency anchore/grype to v0.123.0"
	unnamed := strings.Replace(previous.Body(), ", at commit `older`,", "", 1)
	want := description{"agent/peephole/pins-47", 48, StaleMark, proposal.Title(), proposal.Body()}
	for name, test := range map[string]struct {
		title     string
		body      string
		parent    string
		ignored   bool
		pushed    bool
		described bool
		current   bool
	}{
		"rebuilt on a new commit":                        {title: previous.Title(), body: previous.Body(), parent: "older", pushed: true, described: true, current: true},
		"rebuilt after a person changed the description": {title: "Mine", body: "My notes.", parent: "older", pushed: true, described: true, current: true},
		"rebuilt with only the title behind":             {title: previous.Title(), body: proposal.Body(), parent: "older", pushed: true, described: true, current: true},
		"rebuilt and described already":                  {title: proposal.Title(), body: proposal.Body(), parent: "older", pushed: true, current: true},
		"rebuilt and closed in the meantime":             {title: previous.Title(), body: previous.Body(), parent: "older", ignored: true, pushed: true},
		"at the commit but described for another":        {title: previous.Title(), body: previous.Body(), parent: pullHead, pushed: true, described: true, current: true},
		"at the commit, described without one":           {title: previous.Title(), body: unnamed, parent: pullHead, pushed: true, described: true, current: true},
		"at the commit and described":                    {title: proposal.Title(), body: proposal.Body(), parent: pullHead, current: true},
		"at the commit with notes around it":             {title: "Mine", body: "My notes.\n\n" + proposal.Body(), parent: pullHead, current: true},
		"at the commit in the words of a person":         {title: "Mine", body: "My notes.", parent: pullHead, current: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			branches := &fakeBranches{exists: true, head: github.BranchHead{Parents: []string{test.parent}}, ignored: test.ignored, pulls: []github.ProposedPull{{Number: 48, Title: test.title, Description: test.body, Open: true}}}
			proposer := grypeProposer(t, branches)
			outcome, err := proposer.Propose(t.Context(), grypePull())
			if err != nil || (len(branches.pushed) == 1) != test.pushed || outcome.Current != test.current || outcome.Opened || outcome.Closed {
				t.Fatalf("outcome %+v, %v; pushed %v", outcome, err, branches.pushed)
			}
			if !test.described {
				if len(branches.described) != 0 {
					t.Fatalf("described %+v", branches.described)
				}
				return
			}
			if !slices.Equal(branches.described, []description{want}) || outcome.Pull.Title != want.title || outcome.Pull.Description != want.body {
				t.Fatalf("described %+v, outcome %+v", branches.described, outcome)
			}
			again, err := proposer.Propose(t.Context(), grypePull())
			if err != nil || !again.Current || again.Pushed != "" || len(branches.described) != 1 {
				t.Fatalf("the next poll: %+v, %v; described %d times", again, err, len(branches.described))
			}
		})
	}
}

func TestProposeDescribesAgainAfterAFailure(t *testing.T) {
	t.Parallel()
	previous := grypeProposal(t, grypePull())
	previous.Pull.HeadSHA = "older"
	for name, body := range map[string]string{"peephole's description": previous.Body(), "a description in the words of a person": "My notes."} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			badGateway := &github.StatusError{Status: http.StatusBadGateway}
			branches := &fakeBranches{
				exists: true, head: github.BranchHead{Parents: []string{"older"}}, pulls: []github.ProposedPull{{Number: 48, Title: previous.Title(), Description: body, Open: true}},
				failing: "describe", err: badGateway,
			}
			proposer := grypeProposer(t, branches)
			moment := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
			proposer.Now = func() time.Time { return moment }
			if outcome, err := proposer.Propose(t.Context(), grypePull()); !errors.Is(err, badGateway) || outcome.Current || outcome.Pushed == "" {
				t.Fatalf("a failed description: %+v, %v", outcome, err)
			}
			branches.failing = ""
			if outcome, err := proposer.Propose(t.Context(), grypePull()); err != nil || outcome != (Outcome{}) {
				t.Fatalf("tried again at once: %+v, %v", outcome, err)
			}
			branches.failing, moment = "push", moment.Add(RetryTransient)
			if outcome, err := proposer.Propose(t.Context(), grypePull()); !errors.Is(err, badGateway) || outcome.Current || len(branches.described) != 0 {
				t.Fatalf("a failed push: %+v, %v; described %+v", outcome, err, branches.described)
			}
			branches.failing, branches.files, moment = "", nil, moment.Add(2*RetryTransient)
			outcome, err := proposer.Propose(t.Context(), grypePull())
			if err != nil || !outcome.Current || len(branches.described) != 1 || len(branches.pushed) != 2 || len(branches.files) != 1 {
				t.Fatalf("after the wait: %+v, %v; described %d times, pushed %v", outcome, err, len(branches.described), branches.pushed)
			}
			again, err := proposer.Propose(t.Context(), grypePull())
			if err != nil || !again.Current || len(branches.described) != 1 || len(branches.pushed) != 2 {
				t.Fatalf("the next poll: %+v, %v; described %d times, pushed %v", again, err, len(branches.described), branches.pushed)
			}
		})
	}
}

func TestProposeDescribesAFixWhoseBranchMovedDespiteAnError(t *testing.T) {
	t.Parallel()
	branches := &fakeBranches{
		exists: true, head: github.BranchHead{Parents: []string{"older"}}, pulls: []github.ProposedPull{{Number: 48, Title: "Mine", Description: "My notes.", Open: true}},
		failing: "push", err: &github.StatusError{Status: http.StatusBadGateway},
	}
	proposer := grypeProposer(t, branches)
	moment := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	proposer.Now = func() time.Time { return moment }
	if outcome, err := proposer.Propose(t.Context(), grypePull()); err == nil || outcome.Current {
		t.Fatalf("a failed push: %+v, %v", outcome, err)
	}
	branches.failing, branches.head, moment = "", github.BranchHead{Parents: []string{pullHead}}, moment.Add(RetryTransient)
	if outcome, err := proposer.Propose(t.Context(), grypePull()); err != nil || !outcome.Current || len(branches.described) != 1 || len(branches.pushed) != 1 {
		t.Fatalf("after the wait: %+v, %v; described %d times, pushed %v", outcome, err, len(branches.described), branches.pushed)
	}
}

func TestProposeWritesTheCommitThatItDescribes(t *testing.T) {
	t.Parallel()
	proposal := grypeProposal(t, grypePull())
	previous := proposal
	previous.Pull.HeadSHA = "older"
	for name, pulls := range map[string][]github.ProposedPull{
		"a fix described for another commit": {{Number: 48, Title: previous.Title(), Description: previous.Body(), Open: true}},
		"a branch without a pull request":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			branches := &fakeBranches{
				exists: true, head: github.BranchHead{Parents: []string{pullHead}}, pulls: pulls,
				files: []github.NewFile{{Path: "Dockerfile", Mode: github.ModeFile, Content: []byte("the checksums of another plan")}},
			}
			outcome, err := grypeProposer(t, branches).Propose(t.Context(), grypePull())
			if err != nil || !outcome.Current || !branches.replace || len(branches.described)+len(branches.opened) != 1 {
				t.Fatalf("outcome %+v, %v; branches %+v", outcome, err, branches)
			}
			if !reflect.DeepEqual(branches.files, proposal.Files()) {
				t.Fatalf("the branch carries %+v", branches.files)
			}
		})
	}
}

func TestProposeLeavesAFixAtTheBotsCommitThatItWouldNoLongerMake(t *testing.T) {
	t.Parallel()
	previous := grypeProposal(t, grypePull())
	previous.Pull.HeadSHA = "older"
	branches := &fakeBranches{exists: true, head: github.BranchHead{Parents: []string{pullHead}}, pulls: []github.ProposedPull{{Number: 48, Description: previous.Body(), Open: true}}}
	proposer := grypeProposer(t, branches)
	proposer.Planner.Files = fixedFiles(t)
	outcome, err := proposer.Propose(t.Context(), grypePull())
	if err != nil || outcome != (Outcome{Planned: NoneLeftBehind}) || len(branches.retired)+len(branches.described)+len(branches.pushed) != 0 {
		t.Fatalf("outcome %+v, %v; branches %+v", outcome, err, branches)
	}
}

func TestProposeLeavesAlone(t *testing.T) {
	t.Parallel()
	own := grypePull()
	own.HeadBranch = "agent/peephole/pins-12"
	branches := &fakeBranches{}
	if outcome, err := grypeProposer(t, branches).Propose(t.Context(), own); err != nil || outcome != (Outcome{}) || len(branches.pushed) != 0 {
		t.Fatalf("a fix of a fix: %+v, %v", outcome, err)
	}

	proposer := grypeProposer(t, branches)
	proposer.Planner.Files = recordedFiles{files: map[string][]byte{"base": recorded(t, "grype-0.124.0/fixed.txt"), "bot": recorded(t, "grype-0.124.0/fixed.txt")}}
	if outcome, err := proposer.Propose(t.Context(), grypePull()); err != nil || outcome != (Outcome{Planned: NoneLeftBehind}) || len(branches.pushed) != 0 {
		t.Fatalf("nothing to fix: %+v, %v", outcome, err)
	}
}

func TestProposeWaitsBeforeTryingTheSameCommitAgain(t *testing.T) {
	t.Parallel()
	branches := &fakeBranches{}
	proposer := grypeProposer(t, branches)
	moment := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	proposer.Now = func() time.Time { return moment }
	resolver := proposer.Planner.Resolver
	proposer.Planner.Resolver.Releases = recordedReleases{}
	if _, err := proposer.Propose(t.Context(), grypePull()); err == nil {
		t.Fatal("a missing release was resolved")
	}
	proposer.Planner.Resolver = resolver
	if outcome, err := proposer.Propose(t.Context(), grypePull()); err != nil || outcome.Opened {
		t.Fatalf("tried again at once: %+v, %v", outcome, err)
	}
	other := grypePull()
	other.Number, other.HeadSHA = 50, "another"
	proposer.Planner.Resolver.Releases = recordedReleases{}
	moment = moment.Add(RetryAfter - time.Minute)
	if _, err := proposer.Propose(t.Context(), other); err == nil {
		t.Fatal("a missing release was resolved")
	}
	proposer.Planner.Resolver = resolver
	moment = moment.Add(time.Minute)
	if outcome, err := proposer.Propose(t.Context(), grypePull()); err != nil || !outcome.Opened {
		t.Fatalf("not tried again after the wait: %+v, %v", outcome, err)
	}
	third := grypePull()
	third.Number, third.HeadSHA = 51, "third"
	proposer.Planner.Resolver.Releases = recordedReleases{}
	if _, err := proposer.Propose(t.Context(), third); err == nil {
		t.Fatal("a missing release was resolved")
	}
	if _, kept := proposer.tried["acme/shop#47@"+pullHead]; kept || len(proposer.tried) != 2 {
		t.Fatalf("remembered %v", proposer.tried)
	}
}

func TestProposeReportsFailures(t *testing.T) {
	t.Parallel()
	for step, remembered := range map[string]bool{"pulls": false, "head": false, "push": true, "open": true} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			branches := &fakeBranches{failing: step}
			proposer := grypeProposer(t, branches)
			if _, err := proposer.Propose(t.Context(), grypePull()); err == nil {
				t.Fatal("no error")
			}
			branches.failing = ""
			outcome, err := proposer.Propose(t.Context(), grypePull())
			if err != nil || outcome.Opened == remembered {
				t.Fatalf("after a failed %s: %+v, %v", step, outcome, err)
			}
		})
	}
}

// failingDownloads fails every download with err while it is set.
type failingDownloads struct {
	Downloads
	err *error
}

func (d failingDownloads) Fetch(ctx context.Context, address string, limit int64) ([]byte, error) {
	if *d.err != nil {
		return nil, *d.err
	}
	return d.Downloads.Fetch(ctx, address, limit)
}

func TestProposeTriesAgainByTheKindOfFailure(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	badGateway := &DownloadStatusError{Status: http.StatusBadGateway}
	refusal := fmt.Errorf("%w: invented", ErrMismatch)
	type step struct {
		at        time.Duration
		download  error
		cancelled bool
		push      error
		other     bool
		tried     bool
		opened    bool
	}
	for name, steps := range map[string][]step{
		"a refusal waits six hours": {
			{download: refusal, tried: true},
			{at: RetryAfter - time.Second},
			{at: RetryAfter, tried: true, opened: true},
		},
		"an error nobody listed waits six hours": {
			{download: errors.New("invented"), tried: true},
			{at: RetryAfter - time.Second},
			{at: RetryAfter, tried: true, opened: true},
		},
		"a bad gateway is tried again after ten minutes, then after twenty": {
			{download: badGateway, tried: true},
			{at: 10*time.Minute - time.Second},
			{at: 10 * time.Minute, download: badGateway, tried: true},
			{at: 30*time.Minute - time.Second},
			{at: 30 * time.Minute, tried: true, opened: true},
		},
		"the wait grows to six hours and stays there": {
			{download: badGateway, tried: true},
			{at: 10 * time.Minute, download: badGateway, tried: true},
			{at: 30 * time.Minute, download: badGateway, tried: true},
			{at: 70 * time.Minute, download: badGateway, tried: true},
			{at: 150 * time.Minute, download: badGateway, tried: true},
			{at: 310 * time.Minute, download: badGateway, tried: true},
			{at: 630 * time.Minute, download: badGateway, tried: true},
			{at: 990*time.Minute - time.Second, download: badGateway},
			{at: 990 * time.Minute, download: badGateway, other: true, tried: true},
			{at: 1000 * time.Minute, download: badGateway},
			{at: 1350*time.Minute - time.Second, download: badGateway},
			{at: 1350 * time.Minute, download: badGateway, other: true, tried: true},
			{at: 1710*time.Minute - time.Second, download: badGateway},
			{at: 1710 * time.Minute, tried: true, opened: true},
		},
		"failures of different steps share one schedule": {
			{download: badGateway, tried: true},
			{at: 10 * time.Minute, download: badGateway, tried: true},
			{at: 30 * time.Minute, push: &github.StatusError{Status: http.StatusBadGateway}, tried: true},
			{at: 70*time.Minute - time.Second},
			{at: 70 * time.Minute, tried: true, opened: true},
		},
		"a transient failure of the push follows the same schedule": {
			{push: &github.StatusError{Status: http.StatusServiceUnavailable}, tried: true},
			{at: 10*time.Minute - time.Second},
			{at: 10 * time.Minute, push: &github.StatusError{Status: http.StatusServiceUnavailable}, tried: true},
			{at: 30*time.Minute - time.Second},
			{at: 30 * time.Minute, tried: true, opened: true},
		},
		"a push that GitHub refuses waits six hours": {
			{push: &github.StatusError{Status: http.StatusUnprocessableEntity}, tried: true},
			{at: RetryAfter - time.Second},
			{at: RetryAfter, tried: true, opened: true},
		},
		"the rate limit waits until its reset": {
			{download: &github.RateLimitError{Until: start.Add(45 * time.Minute)}, tried: true},
			{at: 45*time.Minute - time.Second},
			{at: 45 * time.Minute, tried: true, opened: true},
		},
		"a rate limit that is over waits ten minutes": {
			{download: &github.RateLimitError{Until: start.Add(-time.Hour)}, tried: true},
			{at: 10*time.Minute - time.Second},
			{at: 10 * time.Minute, tried: true, opened: true},
		},
		"a rate limit waits six hours at most": {
			{download: &github.RateLimitError{Until: start.Add(24 * time.Hour)}, tried: true},
			{at: RetryAfter - time.Second},
			{at: RetryAfter, tried: true, opened: true},
		},
		"a rate limit does not shorten the wait that follows it": {
			{download: badGateway, tried: true},
			{at: 10 * time.Minute, download: &github.RateLimitError{Until: start.Add(25 * time.Minute)}, tried: true},
			{at: 25*time.Minute - time.Second},
			{at: 25 * time.Minute, download: badGateway, tried: true},
			{at: 45*time.Minute - time.Second},
			{at: 45 * time.Minute, tried: true, opened: true},
		},
		"a shutdown is not remembered": {
			{download: context.Canceled, cancelled: true, tried: true},
			{tried: true, opened: true},
		},
		"a cancellation that is not of this call waits six hours": {
			{download: fmt.Errorf("below: %w", context.Canceled), tried: true},
			{at: RetryAfter - time.Second},
			{at: RetryAfter, tried: true, opened: true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			branches := &fakeBranches{}
			proposer := grypeProposer(t, branches)
			var moment time.Time
			var failure error
			proposer.Now = func() time.Time { return moment }
			proposer.Planner.Resolver.Downloads = failingDownloads{Downloads: proposer.Planner.Resolver.Downloads, err: &failure}
			for index, step := range steps {
				moment, failure, branches.err = start.Add(step.at), step.download, step.push
				if branches.failing = ""; step.push != nil {
					branches.failing = "push"
				}
				if step.other {
					other := grypePull()
					other.Number = 50 + index
					if _, err := proposer.Propose(t.Context(), other); err == nil {
						t.Fatalf("step %d: the other pull request did not fail", index)
					}
				}
				ctx, cancel := context.WithCancel(t.Context())
				if step.cancelled {
					cancel()
				}
				outcome, err := proposer.Propose(ctx, grypePull())
				cancel()
				if tried := err != nil || outcome.Opened; tried != step.tried || outcome.Opened != step.opened {
					t.Fatalf("step %d at %s: tried %v, outcome %+v, %v", index, step.at, tried, outcome, err)
				}
			}
		})
	}
}

// panickingDownloads panics at every download and counts them.
type panickingDownloads struct {
	Downloads
	fetched *int
}

func (d panickingDownloads) Fetch(context.Context, string, int64) ([]byte, error) {
	*d.fetched++
	panic("broken download")
}

func TestProposeWaitsAfterAPanic(t *testing.T) {
	t.Parallel()
	proposer := grypeProposer(t, &fakeBranches{})
	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	moment, fetched := start, 0
	proposer.Now = func() time.Time { return moment }
	downloads := proposer.Planner.Resolver.Downloads
	proposer.Planner.Resolver.Downloads = panickingDownloads{Downloads: downloads, fetched: &fetched}
	var logs bytes.Buffer
	journal := guard.NewJournal(slog.New(slog.NewTextHandler(&logs, nil)))
	poll := func() (outcome Outcome, err error) {
		err = journal.Call(t.Context(), "propose a fix", func() (err error) {
			outcome, err = proposer.Propose(t.Context(), grypePull())
			return err
		})
		return outcome, err
	}
	if _, err := poll(); !errors.Is(err, guard.ErrPanic) || fetched != 1 {
		t.Fatalf("%d downloads, %v", fetched, err)
	}
	for _, at := range []time.Duration{0, RetryTransient, RetryAfter - time.Second} {
		moment = start.Add(at)
		if outcome, err := poll(); err != nil || outcome != (Outcome{}) || fetched != 1 {
			t.Fatalf("after %s: %+v, %d downloads, %v", at, outcome, fetched, err)
		}
	}
	if text := logs.String(); strings.Count(text, "msg=") != 1 || !strings.Contains(text, `cause="broken download"`) || !strings.Contains(text, "panickingDownloads.Fetch") {
		t.Fatalf("logs %s", text)
	}
	moment, proposer.Planner.Resolver.Downloads = start.Add(RetryAfter), downloads
	if outcome, err := poll(); err != nil || !outcome.Opened {
		t.Fatalf("not tried again after the wait: %+v, %v", outcome, err)
	}
}

func TestProposeForgetsAttemptsInTime(t *testing.T) {
	t.Parallel()
	proposer := grypeProposer(t, &fakeBranches{})
	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	moment := start
	failure := error(&DownloadStatusError{Status: http.StatusBadGateway})
	proposer.Now = func() time.Time { return moment }
	proposer.Planner.Resolver.Downloads = failingDownloads{Downloads: proposer.Planner.Resolver.Downloads, err: &failure}
	for index, at := range []time.Duration{0, RetryTransient + RetryAfter - time.Second, RetryTransient + RetryAfter} {
		pull := grypePull()
		pull.Number, moment = pull.Number+index, start.Add(at)
		if _, err := proposer.Propose(t.Context(), pull); err == nil {
			t.Fatalf("pull request %d did not fail", pull.Number)
		}
		if _, kept := proposer.tried["acme/shop#47@"+pullHead]; kept != (index < 2) {
			t.Fatalf("after pull request %d at %s: remembered %v", pull.Number, at, proposer.tried)
		}
	}
}

func TestProposalText(t *testing.T) {
	t.Parallel()
	proposal, _, err := Planner{Files: grypeFiles(t), Resolver: grypeResolver(t), Prefix: "agent/peephole/"}.Plan(t.Context(), grypePull())
	if err != nil {
		t.Fatal(err)
	}
	body := proposal.Body()
	for _, want := range []string{
		"carries #47 unchanged, at commit `" + pullHead + "`, and adds one commit",
		"| `Dockerfile` | 57 | [`grype_0.124.0_linux_amd64.tar.gz`](" + grypeAMD64 + ") | `" + oldAMD64 + "` | `" + newAMD64 + "` |",
		"its Sigstore bundle verifies against `https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main`",
		"GitHub's digest of the file",
		"never approves or merges it",
		"closes #47",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "not signed") {
		t.Errorf("a signed file is called unsigned:\n%s", body)
	}
	if preview := proposal.Preview(); !strings.HasPrefix(preview, "Nothing was written. peephole would push one commit on top of "+pullHead+" to agent/peephole/pins-47 and open this pull request into main:\n\nTitle: Update dependency anchore/grype to v0.124.0, with its checksums\n\n") || !strings.Contains(preview, "Commit message:\n\nPin the checksums of GRYPE_VERSION 0.124.0") {
		t.Errorf("preview = %s", preview)
	}
	diff := proposal.Diff()
	if !strings.Contains(diff, "@@ line 57 @@\n-ADD --checksum=sha256:"+oldAMD64) || !strings.Contains(diff, "+ADD --checksum=sha256:"+newARM64) {
		t.Errorf("diff = %s", diff)
	}

	unsigned := proposal
	unsigned.Pull.Title = "Update `x` <!-- hidden -->\n@someone"
	unsigned.Resolutions = []Resolution{{Stale: proposal.Resolutions[0].Stale, Evidence: []Evidence{proposal.Resolutions[0].Evidence[0]}}}
	unsigned.Resolutions[0].Evidence[0].Signer = nil
	unsigned.Resolutions[0].Evidence[0].GitHubDigest = false
	body = unsigned.Body()
	if !strings.Contains(body, "**A checksum file is not signed.**") || !strings.Contains(body, "`grype_0.124.0_checksums.txt`](https://github.com/anchore/grype/releases/download/v0.124.0/grype_0.124.0_checksums.txt), not signed") || strings.Contains(body, "GitHub's digest") {
		t.Errorf("unsigned body:\n%s", body)
	}
	if title := unsigned.Title(); strings.Contains(title, "\n") {
		t.Errorf("title = %q", title)
	}
	if message := unsigned.Message(); !strings.Contains(message, "which is not signed") {
		t.Errorf("message = %q", message)
	}
}
