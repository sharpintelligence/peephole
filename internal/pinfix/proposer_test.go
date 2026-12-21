package pinfix

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
)

type fakeBranches struct {
	head    github.BranchHead
	exists  bool
	pulls   []github.ProposedPull
	failing string

	pushed  []string
	replace bool
	files   []github.NewFile
	message string
	opened  []string
	body    string
}

func (b *fakeBranches) fail(step string) error {
	if b.failing == step {
		return errors.New(step + " failed")
	}
	return nil
}

func (b *fakeBranches) Head(context.Context, string, string) (github.BranchHead, bool, error) {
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
	return "fixcommit", nil
}

func (b *fakeBranches) Open(_ context.Context, _, branch, base, title, body string) (github.ProposedPull, error) {
	if err := b.fail("open"); err != nil {
		return github.ProposedPull{}, err
	}
	b.opened, b.body = append(b.opened, branch+"->"+base+": "+title), body
	return github.ProposedPull{Number: 48, URL: "https://github.com/acme/shop/pull/48", Open: true}, nil
}

func grypeProposer(t *testing.T, branches *fakeBranches) *Proposer {
	t.Helper()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	return &Proposer{
		Planner: Planner{Files: grypeFiles(t), Resolver: grypeResolver(t), Prefix: "agent/peephole/"}, Branches: branches,
		Now: func() time.Time { return now },
	}
}

func TestProposeOpensAPullRequestBesideTheBots(t *testing.T) {
	t.Parallel()
	branches := &fakeBranches{}
	outcome, err := grypeProposer(t, branches).Propose(t.Context(), grypePull())
	if err != nil || !outcome.Opened || outcome.Pushed != "fixcommit" || outcome.Pull.Number != 48 {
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
	}{
		"up to date":                {branches: fakeBranches{exists: true, head: github.BranchHead{Parents: []string{pullHead}}, pulls: open}},
		"the bot pushed again":      {branches: fakeBranches{exists: true, head: github.BranchHead{Parents: []string{"older"}}, pulls: open}, pushed: true, replace: true},
		"the branch lost":           {branches: fakeBranches{pulls: open}, pushed: true},
		"pushed but never opened":   {branches: fakeBranches{exists: true, head: github.BranchHead{Parents: []string{pullHead}}}, opened: true},
		"closed by a person":        {branches: fakeBranches{pulls: []github.ProposedPull{{Number: 48}}}},
		"merged":                    {branches: fakeBranches{pulls: []github.ProposedPull{{Number: 48, Merged: true}}}},
		"a merge commit on the fix": {branches: fakeBranches{exists: true, head: github.BranchHead{Parents: []string{pullHead, "other"}}, pulls: open}, pushed: true, replace: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			branches := test.branches
			outcome, err := grypeProposer(t, &branches).Propose(t.Context(), grypePull())
			if err != nil || (len(branches.pushed) == 1) != test.pushed || branches.replace != test.replace || (len(branches.opened) == 1) != test.opened || outcome.Opened != test.opened {
				t.Fatalf("outcome %+v, %v; pushed %v replace %v opened %v", outcome, err, branches.pushed, branches.replace, branches.opened)
			}
		})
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
	if outcome, err := proposer.Propose(t.Context(), grypePull()); err != nil || outcome != (Outcome{}) || len(branches.pushed) != 0 {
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

func TestProposalText(t *testing.T) {
	t.Parallel()
	proposal, _, err := Planner{Files: grypeFiles(t), Resolver: grypeResolver(t), Prefix: "agent/peephole/"}.Plan(t.Context(), grypePull())
	if err != nil {
		t.Fatal(err)
	}
	body := proposal.Body()
	for _, want := range []string{
		"carries #47 unchanged",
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
