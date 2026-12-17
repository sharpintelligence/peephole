package controller_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/merger"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const (
	envControl       = "PEEPHOLE_CONTRACT_CONTROL"
	envDoorstep      = "PEEPHOLE_CONTRACT_DOORSTEP"
	envTokenFile     = "PEEPHOLE_CONTRACT_TOKEN_FILE"
	doorstepsProject = "example-user/homelab"
)

var errAnswerLost = errors.New("the answer was lost")

// doorstepsGitHub is what the stand-in for GitHub holds that doorstep works with.
type doorstepsGitHub struct {
	Pulls []struct {
		Number      int    `json:"number"`
		Head        string `json:"head"`
		BaseBranch  string `json:"base_branch"`
		Open        bool   `json:"open"`
		Merged      bool   `json:"merged"`
		MergeCommit string `json:"merge_commit"`
	} `json:"pulls"`
	Commits []struct {
		SHA     string `json:"sha"`
		Message string `json:"message"`
	} `json:"commits"`
}

// jointRun is a controller that works with the same GitHub as a real doorstep.
// While isLate is set, GitHub shows no merge yet. While isLosing is set, no
// answer of doorstep arrives.
type jointRun struct {
	*merging
	*fakeGitHub
	client   *merger.Client
	isLate   bool
	isLosing bool
}

func newJointRun(t *testing.T) *jointRun {
	t.Helper()
	m := newMerging(t)
	r := &jointRun{merging: m, fakeGitHub: m.gitHub, client: merger.NewClient(os.Getenv(envDoorstep), os.Getenv(envTokenFile))}
	m.gitHub.pulls = m.gitHub.pulls[:1]
	m.options.GitHub, m.options.Merging.Merger, m.options.Merging.Commits = r, r, r
	return r
}

// Ask gives the repository the name it has at doorstep.
func (r *jointRun) Ask(ctx context.Context, request merger.Request) (merger.Answer, error) {
	request.Repository = doorstepsProject
	answer, err := r.client.Ask(ctx, request)
	if r.isLosing {
		return merger.Answer{State: merger.Unanswered}, errAnswerLost
	}
	return answer, err
}

func (r *jointRun) act(ctx context.Context, name string) (doorstepsGitHub, error) {
	var found doorstepsGitHub
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, os.Getenv(envControl)+"/"+name, nil) //nolint:gosec // the recipe names the address
	if err != nil {
		return found, err
	}
	response, err := http.DefaultClient.Do(request) //nolint:gosec // the recipe names the address
	if err != nil {
		return found, err
	}
	defer func() { _ = response.Body.Close() }()
	return found, json.NewDecoder(response.Body).Decode(&found)
}

func (r *jointRun) mustAct(t *testing.T, name string) doorstepsGitHub {
	t.Helper()
	found, err := r.act(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// propose has the bot open a pull request with the update, and a runner approve it.
func (r *jointRun) propose(t *testing.T) {
	t.Helper()
	state := r.mustAct(t, "propose")
	opened := state.Pulls[len(state.Pulls)-1]
	pull := r.pulls[0]
	pull.Number = opened.Number
	r.pulls = []github.PullRequest{pull}
	r.show(t, opened.Head)
	r.approve(t, opened.Number)
	r.base = state.Commits[0].SHA
}

// show makes a commit the head of the pull request, with the content of the update.
func (r *jointRun) show(t *testing.T, sha string) {
	t.Helper()
	r.pulls[0].HeadSHA = sha
	r.comparison.Commits = slices.Clone(r.comparison.Commits)
	r.comparison.Commits[0].SHA = sha
	r.pushes = slices.Clone(r.pushes)
	r.pushes[0].After = sha
	r.comparison.Files = slices.Clone(r.comparison.Files)
	r.comparison.Files[0].SHA = sha + " deploy/values.yaml"
	r.contents[r.comparison.Files[0].SHA] = webImage("1.2.4", "b")
}

func (r *jointRun) PullRequest(ctx context.Context, name string, number int) (github.PullRequest, error) {
	pull := r.pulls[0]
	state, err := r.act(ctx, "state")
	if err != nil {
		return pull, err
	}
	for _, found := range state.Pulls {
		if found.Number != number {
			continue
		}
		pull.Number, pull.HeadSHA, pull.BaseBranch, pull.Open = number, found.Head, found.BaseBranch, found.Open || r.isLate
		if found.Merged && !r.isLate {
			merged := time.Now()
			pull.MergedAt, pull.MergeCommit = &merged, found.MergeCommit
		}
	}
	return pull, nil
}

func (r *jointRun) OpenPullRequests(ctx context.Context, name string) ([]github.PullRequest, error) {
	pull, err := r.PullRequest(ctx, name, r.pulls[0].Number)
	if err != nil || !pull.Open {
		return nil, err
	}
	return []github.PullRequest{pull}, nil
}

func (r *jointRun) commitsOfMain(ctx context.Context) ([]github.Commit, error) {
	state, err := r.act(ctx, "state")
	var found []github.Commit
	for index, commit := range state.Commits {
		made := github.Commit{SHA: commit.SHA, Message: commit.Message}
		if index+1 < len(state.Commits) {
			made.Parents = []string{state.Commits[index+1].SHA}
		}
		found = append(found, made)
	}
	return found, err
}

func (r *jointRun) CommitSince(ctx context.Context, _, base, _ string, wanted func(github.Commit) bool) (github.Commit, bool, error) {
	all, err := r.commitsOfMain(ctx)
	if err != nil {
		return github.Commit{}, false, err
	}
	at := slices.IndexFunc(all, func(commit github.Commit) bool { return commit.SHA == base })
	if at < 0 {
		return github.Commit{}, false, github.ErrRewritten
	}
	if found := slices.IndexFunc(all[:at], wanted); found >= 0 {
		return all[found], true, nil
	}
	return github.Commit{}, false, nil
}

func (r *jointRun) Commit(ctx context.Context, _, sha string) (github.Commit, error) {
	all, err := r.commitsOfMain(ctx)
	if err != nil {
		return github.Commit{}, err
	}
	if at := slices.IndexFunc(all, func(commit github.Commit) bool { return commit.SHA == sha }); at >= 0 {
		return all[at], nil
	}
	return github.Commit{}, github.ErrNotFound
}

// expect polls once and compares what peephole recorded.
func (r *jointRun) expect(t *testing.T, step, requests string, outcome policy.Outcome, codes string) {
	t.Helper()
	r.mustPoll(t)
	if got := r.latest(t); r.requests(t) != requests || got.outcome != outcome || got.codes != codes || got.number != r.pulls[0].Number {
		t.Errorf("%s: requests %s, want %s; decision %+v, want %s %s for #%d", step, r.requests(t), requests, got, outcome, codes, r.pulls[0].Number)
	}
}

// TestTheControllerWithDoorstep runs only for `just doorstep-contract`. The steps share one doorstep, whose token is revoked in the last.
func TestTheControllerWithDoorstep(t *testing.T) {
	if os.Getenv(envControl) == "" {
		t.Skipf("%s is unset: run just doorstep-contract", envControl)
	}
	for _, scenario := range []struct {
		name string
		run  func(*testing.T, *jointRun)
	}{
		{"an approval is merged", func(t *testing.T, r *jointRun) {
			t.Helper()
			r.expect(t, "first", "merged:merged", policy.Merge, "")
			if text := r.comments[int64(100+r.created)]; !strings.Contains(text, "doorstep merged this as") {
				t.Errorf("comment = %s", text)
			}
		}},
		{"the base moves during the merge", func(t *testing.T, r *jointRun) {
			t.Helper()
			r.mustAct(t, "push-during-the-merge")
			r.expect(t, "first", "misplaced:misplaced merged_onto_moved_base", policy.NeedsPerson, "merge-refused")
		}},
		{"a merge whose answer was lost is taken back", func(t *testing.T, r *jointRun) {
			t.Helper()
			r.isLosing = true
			r.expect(t, "lost", "open:unanswered", policy.Merge, "")
			r.isLosing = false
			r.propose(t)
			r.expect(t, "comes again", "merged:unanswered,merged", policy.NeedsPerson, "merged-before")
		}},
		{"the base moved before a merge whose answer was lost", func(t *testing.T, r *jointRun) {
			t.Helper()
			r.isLosing = true
			moved := r.mustAct(t, "push")
			r.expect(t, "lost", "open:unanswered", policy.Merge, "")
			r.isLosing = false
			r.expect(t, "repeat", "open:unanswered,refused base_moved", policy.Merge, "")
			r.base = moved.Commits[0].SHA
			r.later(t, "6 minutes")
			r.expect(t, "searched again", "abandoned:unanswered,refused base_moved,abandoned; merged:merged", policy.Merge, "")
		}},
		{"GitHub shows a merge whose answer was lost only after a new approval", func(t *testing.T, r *jointRun) {
			t.Helper()
			r.isLosing, r.isLate = true, true
			r.expect(t, "lost", "open:unanswered", policy.Merge, "")
			r.isLosing = false
			r.base = r.mustAct(t, "state").Commits[0].SHA
			r.later(t, "6 minutes")
			r.expect(t, "approved at the merge itself", "merged:unanswered,merged", policy.Hold, "merge-refused")
		}},
		{"another commit after a lost answer", func(t *testing.T, r *jointRun) {
			t.Helper()
			r.isLosing = true
			r.mustAct(t, "push")
			r.expect(t, "lost", "open:unanswered", policy.Merge, "")
			state := r.mustAct(t, "push-update")
			r.show(t, state.Pulls[len(state.Pulls)-1].Head)
			r.expect(t, "moved on", "abandoned:unanswered,abandoned", policy.Hold, "verdict-missing")
		}},
		{"the token is revoked after a merge whose answer was lost", func(t *testing.T, r *jointRun) {
			t.Helper()
			r.isLosing, r.isLate = true, true
			r.expect(t, "lost", "open:unanswered", policy.Merge, "")
			r.isLosing = false
			r.mustAct(t, "revoke")
			r.expect(t, "revoked", "open:unanswered,refused unauthorized", policy.Hold, "merge-refused")
			r.isLate = false
			r.propose(t)
			r.expect(t, "comes again", "merged:unanswered,refused unauthorized,merged", policy.NeedsPerson, "merged-before")
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			r := newJointRun(t)
			r.propose(t)
			scenario.run(t, r)
			t.Log("#" + strconv.Itoa(r.pulls[0].Number) + " " + r.requests(t))
		})
	}
}
