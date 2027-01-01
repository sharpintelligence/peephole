package controller_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/merger"
	"github.com/sharpintelligence/peephole/internal/merger/mergertest"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const (
	mainCommit  = "4444444444444444444444444444444444444444"
	laterCommit = "5555555555555555555555555555555555555555"
	pullSeven   = repository + "#7"
	unlistable  = "unlistable"
	rewritten   = "rewritten"
	tooMany     = "too many"
	baseGone    = "base gone"
)

// searching finds nothing in the way of an approval at the given commit of the base branch.
type searching struct{ base *string }

func (s searching) Offer(_ context.Context, _ store.Lease, decision policy.Decision, _ facts.Snapshot) (policy.Decision, error) {
	if decision.Outcome == policy.Merge {
		decision.SearchedBase = *s.base
	}
	return decision, nil
}

// reversible says that the update can be rolled back.
type reversible struct{ result facts.Reversibility }

func (reversible) Name() string { return "rollback" }

func (r reversible) Enrich(_ context.Context, snapshot *facts.Snapshot) error {
	snapshot.Rollback = &facts.RollbackReport{Result: r.result}
	return nil
}

type commits map[string]github.Commit

func (c commits) Commit(_ context.Context, _, sha string) (github.Commit, error) {
	if found, known := c[sha]; known {
		return found, nil
	}
	return github.Commit{}, errDown
}

// CommitSince searches all of them as commits that main got after mainCommit.
func (c commits) CommitSince(_ context.Context, _, base, branch string, wanted func(github.Commit) bool) (github.Commit, bool, error) {
	if base != mainCommit || branch != "main" {
		return github.Commit{}, false, fmt.Errorf("asked for the commits of %s since %s", branch, base)
	}
	for name, failure := range map[string]error{unlistable: errDown, rewritten: github.ErrRewritten, tooMany: github.ErrIncomplete, baseGone: github.ErrNotFound} {
		if _, fails := c[name]; fails {
			return github.Commit{}, false, failure
		}
	}
	for sha, commit := range c {
		if commit.SHA = sha; wanted(commit) {
			return commit, true, nil
		}
	}
	return github.Commit{}, false, nil
}

type merging struct {
	*fixture
	doorstep *mergertest.Doorstep
	commits  commits
	base     string
}

// newMerging has one pull request that is safe to merge, and merging switched on.
func newMerging(t *testing.T) *merging {
	t.Helper()
	m := &merging{fixture: newFixture(t), doorstep: mergertest.New(t), commits: commits{}, base: mainCommit}
	m.gitHub.pulls[0].URL = "https://github.example/acme/shop/pull/7"
	m.options.Verdicts = m.database
	m.options.Reviews = searching{&m.base}
	m.options.Enrichers = append(m.options.Enrichers, reversible{facts.Reversible})
	m.soaked(t)
	m.approve(t, 7)
	m.options.Merging = &controller.Merging{Merger: merger.NewClient(m.doorstep.URL, mergertest.TokenFile(t)), Log: m.database, Commits: m.commits, Repositories: []string{strings.ToUpper(repository)}}
	m.doorstep.Open(pullSeven, mergertest.Pull{Head: head, Base: mainCommit})
	return m
}

// approve has a runner approve the pull request as the controller describes it.
func (m *merging) approve(t *testing.T, number int) {
	t.Helper()
	if err := m.database.Release(t.Context(), store.Lease{Name: store.RepositoryLease + repository, Owner: "me"}); err != nil {
		t.Fatal(err)
	}
	snapshot := storetest.Snapshot(number)
	snapshot.Pushes, snapshot.Subject.HeadSHA = m.gitHub.pushes, m.gitHub.pulls[0].HeadSHA
	storetest.Approve(t, m.database, snapshot)
	if err := m.database.Release(t.Context(), storetest.Lease(t, m.database)); err != nil {
		t.Fatal(err)
	}
}

func (m *merging) poll(t *testing.T) error {
	t.Helper()
	return controller.New(m.options).Poll(t.Context())
}

func (m *merging) mustPoll(t *testing.T) {
	t.Helper()
	if err := m.poll(t); err != nil {
		t.Fatal(err)
	}
}

func (m *merging) requests(t *testing.T) string {
	t.Helper()
	var found string
	if err := m.pool.QueryRow(t.Context(), `SELECT coalesce(string_agg(r.state || ':' || (SELECT string_agg(trim(a.state || ' ' || a.code), ',' ORDER BY a.id) FROM merge_answers a WHERE a.request_id = r.id), '; ' ORDER BY r.id), '') FROM merge_requests r`).Scan(&found); err != nil {
		t.Fatal(err)
	}
	return found
}

func (m *merging) later(t *testing.T, by string) {
	t.Helper()
	if _, err := m.pool.Exec(t.Context(), `ALTER TABLE merge_requests DISABLE TRIGGER USER; ALTER TABLE merge_answers DISABLE TRIGGER USER;
		UPDATE merge_requests SET last_sent_at = last_sent_at - '`+by+`'::interval; UPDATE merge_answers SET answered_at = answered_at - '`+by+`'::interval;
		ALTER TABLE merge_requests ENABLE TRIGGER USER; ALTER TABLE merge_answers ENABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
}

func TestAnApprovedChangeIsMerged(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	m.mustPoll(t)
	asked := m.doorstep.Asked()
	if len(asked) != 1 || asked[0].HeadSHA != head || asked[0].BaseSHA != mainCommit || asked[0].Migration || asked[0].Reason != "every check of peephole passed, and review 1 supports the merge" || asked[0].PolicyVersion != m.options.Policy.Digest() || asked[0].EvidenceURL != "https://github.example/acme/shop/pull/7#issuecomment-101" {
		t.Fatalf("asked %+v", asked)
	}
	if pull := m.doorstep.Pull(pullSeven); pull.MergeCommit == "" || m.requests(t) != "merged:merged" || m.latest(t).outcome != policy.Merge {
		t.Errorf("pull %+v, requests %s, decision %+v", pull, m.requests(t), m.latest(t))
	}
	if text := m.gitHub.comments[101]; !strings.Contains(text, "doorstep merged this as "+strings.Repeat("e", 40)) || strings.Contains(text, "Shadow mode") {
		t.Errorf("comment = %s", text)
	}
}

func TestNothingIsAskedWithMergingOff(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*merging){
		"off":                func(m *merging) { m.options.Merging = nil },
		"another repository": func(m *merging) { m.options.Merging.Repositories = []string{"acme/other"} },
		"no repository":      func(m *merging) { m.options.Merging.Repositories = nil },
	} {
		m := newMerging(t)
		change(m)
		m.mustPoll(t)
		if asked := m.doorstep.Asked(); len(asked) != 0 || m.latest(t).outcome != policy.Merge || !strings.Contains(m.gitHub.comments[101], "Shadow mode") || m.requests(t) != "" {
			t.Errorf("%s: asked %+v, decision %+v", name, asked, m.latest(t))
		}
	}
}

func TestOnlyApprovalsAreRequested(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	m.options.Verdicts = verdicts{recommendation: review.Hold}
	m.mustPoll(t)
	if asked := m.doorstep.Asked(); len(asked) != 0 || m.latest(t).outcome != policy.Hold || strings.Contains(m.gitHub.comments[101], "Shadow mode") {
		t.Errorf("asked %+v, decision %+v", asked, m.latest(t))
	}
}

func TestAMigrationIsFlaggedUnlessItIsKnownToBeNone(t *testing.T) {
	t.Parallel()

	for _, result := range []facts.Reversibility{facts.NotReversible, facts.Undetermined} {
		m := newMerging(t)
		m.options.Enrichers = append(m.options.Enrichers, reversible{result})
		m.doorstep.Open(pullSeven, mergertest.Pull{Head: head, Base: mainCommit, NotMigratable: true})
		for range 2 {
			m.mustPoll(t)
		}
		if asked := m.doorstep.Asked(); len(asked) != 1 || !asked[0].Migration || m.latest(t).outcome != policy.Hold || m.latest(t).codes != "merge-refused" {
			t.Errorf("%s: asked %+v, decision %+v", result, asked, m.latest(t))
		}
	}
}

// TestNothingIsFlaggedIfNothingIsDeployed has no rendering, as for the version
// of an action, and a merger that deploys nothing from the repository.
func TestNothingIsFlaggedIfNothingIsDeployed(t *testing.T) {
	t.Parallel()

	for statement, flagged := range map[string]bool{"": true, ", deploys_nothing: true": false} {
		m := newMerging(t)
		parsed, err := policy.Parse([]byte(strings.Replace(policyText, "soak: 7d", "soak: 7d"+statement, 1)))
		if err != nil {
			t.Fatal(err)
		}
		m.options.Policy = parsed
		m.options.Enrichers = m.options.Enrichers[:len(m.options.Enrichers)-1]
		m.doorstep.Open(pullSeven, mergertest.Pull{Head: head, Base: mainCommit, NotMigratable: true})
		m.mustPoll(t)
		if asked := m.doorstep.Asked(); len(asked) != 1 || asked[0].Migration != flagged || (m.latest(t).outcome == policy.Merge) == flagged {
			t.Errorf("%q: asked %+v, decision %+v", statement, asked, m.latest(t))
		}
	}
}

// TestRefusals polls three times at once and once more after an hour.
func TestRefusals(t *testing.T) {
	t.Parallel()

	refuse := func(status int, code string) func(*merging) {
		return func(m *merging) {
			m.doorstep.Before = func(writer http.ResponseWriter) bool { mergertest.Refuse(writer, status, code, "because"); return true }
		}
	}
	for name, test := range map[string]struct {
		change    func(*merging)
		outcome   policy.Outcome
		asked     int
		askedNext int
	}{
		"the head moved":              {func(m *merging) { m.doorstep.Open(pullSeven, mergertest.Pull{Head: laterCommit, Base: mainCommit}) }, policy.Hold, 1, 2},
		"the base moved, seen late":   {func(m *merging) { m.doorstep.Open(pullSeven, mergertest.Pull{Head: head, Base: laterCommit}) }, policy.Hold, 1, 2},
		"revoked":                     {func(m *merging) { m.doorstep.Revoke() }, policy.Hold, 1, 2},
		"unknown pull request":        {refuse(http.StatusNotFound, "not_found"), policy.Hold, 1, 2},
		"checks pending":              {refuse(http.StatusConflict, "checks_pending"), policy.Hold, 1, 2},
		"not by the bot":              {refuse(http.StatusConflict, "author_not_allowed"), policy.NeedsPerson, 1, 1},
		"refused by GitHub":           {refuse(http.StatusConflict, "merge_rejected"), policy.NeedsPerson, 1, 1},
		"a code from a later version": {refuse(http.StatusConflict, "brand_new"), policy.NeedsPerson, 1, 1},
		"merged into another branch":  {refuse(http.StatusConflict, "merged_into_wrong_base"), policy.NeedsPerson, 1, 1},
		"merged onto another commit":  {func(m *merging) { m.doorstep.During = func(p *mergertest.Pull) { p.Base = laterCommit } }, policy.NeedsPerson, 1, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := newMerging(t)
			test.change(m)
			for range 3 {
				m.mustPoll(t)
			}
			got, values := m.latest(t), m.doorstep.Asked()
			if got.outcome != test.outcome || got.codes != "merge-refused" || len(values) != test.asked || !strings.Contains(m.gitHub.comments[101], "doorstep answered") {
				t.Errorf("decision %+v after %d requests, comment %s", got, len(values), m.gitHub.comments[101])
			}
			m.later(t, "61 minutes")
			m.mustPoll(t)
			asked := m.doorstep.Asked()
			if len(asked) != test.askedNext {
				t.Errorf("%d requests after an hour, want %d", len(asked), test.askedNext)
			}
			for _, request := range asked {
				if request != values[0] {
					t.Errorf("another request has other values: %+v", request)
				}
			}
		})
	}
}

func TestAMovedBaseIsAskedAgainAfterANewSearch(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	m.doorstep.Open(pullSeven, mergertest.Pull{Head: head, Base: laterCommit})
	m.mustPoll(t)
	if got := m.latest(t); got.outcome != policy.Hold || got.codes != "merge-refused" {
		t.Errorf("decision = %+v", got)
	}
	m.base = laterCommit
	m.later(t, "6 minutes")
	m.commits[rewritten] = github.Commit{}
	m.mustPoll(t)
	if asked := m.doorstep.Asked(); len(asked) != 2 || asked[1].BaseSHA != laterCommit || m.requests(t) != "refused:refused base_moved; merged:merged" {
		t.Errorf("asked %+v, requests %s", asked, m.requests(t))
	}
}

func TestALostAnswerIsAskedForAgain(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	m.doorstep.LoseAnswers(true)
	for range 2 {
		m.mustPoll(t)
	}
	if got := m.latest(t); got.outcome != policy.Merge || m.requests(t) != "open:unanswered,unanswered" {
		t.Errorf("decision %+v, requests %s", got, m.requests(t))
	}
	m.doorstep.LoseAnswers(false)
	m.later(t, "6 minutes")
	m.commits[rewritten] = github.Commit{}
	m.mustPoll(t)
	asked := m.doorstep.Asked()
	if len(asked) != 3 || asked[0] != asked[2] || m.requests(t) != "merged:unanswered,unanswered,merged" {
		t.Errorf("asked %+v, requests %s", asked, m.requests(t))
	}
}

// crash ends the process after the request is written and before it is sent.
type crash struct{}

func (crash) Ask(context.Context, merger.Request) (merger.Answer, error) {
	panic("the process ends here")
}

func TestACrashBeforeTheSendLosesNothing(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	working := m.options.Merging
	broken := *working
	broken.Merger = crash{}
	m.options.Merging = &broken
	if err := m.poll(t); err == nil {
		t.Fatal("no error")
	}
	open, err := m.database.OpenMergeRequests(t.Context(), repository)
	if err != nil || len(open) != 1 || len(m.doorstep.Asked()) != 0 {
		t.Fatalf("open %+v, %v", open, err)
	}
	m.options.Merging, m.options.Owner = working, "another replica"
	if err := m.database.Release(t.Context(), store.Lease{Name: store.RepositoryLease + repository, Owner: "me"}); err != nil {
		t.Fatal(err)
	}
	m.mustPoll(t)
	if len(m.doorstep.Asked()) != 1 || m.requests(t) != "merged:merged" {
		t.Errorf("asked %+v, requests %s", m.doorstep.Asked(), m.requests(t))
	}
}

func TestValuesThatChangedWaitUntilTheOldRequestIsSettled(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	m.doorstep.Before = func(writer http.ResponseWriter) bool {
		mergertest.Refuse(writer, http.StatusServiceUnavailable, "unavailable", "wait")
		return true
	}
	m.mustPoll(t)
	m.base = laterCommit
	m.commits[unlistable] = github.Commit{}
	m.mustPoll(t)
	if len(m.doorstep.Asked()) != 1 {
		t.Errorf("asked %+v", m.doorstep.Asked())
	}
	delete(m.commits, unlistable)
	m.later(t, "6 minutes")
	m.mustPoll(t)
	if asked := m.doorstep.Asked(); len(asked) != 2 || asked[1].BaseSHA != laterCommit || m.requests(t) != "abandoned:unanswered unavailable,abandoned; open:unanswered unavailable" {
		t.Errorf("asked %+v, requests %s", asked, m.requests(t))
	}
}

// TestTheOldMergeIsLookedForBeforeARequestIsReplaced loses an answer while GitHub goes on to show the pull request as open.
func TestTheOldMergeIsLookedForBeforeARequestIsReplaced(t *testing.T) {
	t.Parallel()

	mergedAs := strings.Repeat("e", 40)
	byDoorstep := "Update\n\nDoorstep-Approved-Head: " + head
	for name, test := range map[string]struct {
		landed   commits
		requests string
		outcome  policy.Outcome
		codes    string
		asked    int
		failed   bool
	}{
		"merged":                    {commits{mergedAs: {Message: byDoorstep, Parents: []string{mainCommit}}}, "merged:unanswered,merged", policy.Hold, "merge-refused", 1, false},
		"merged onto another":       {commits{mergedAs: {Message: byDoorstep, Parents: []string{laterCommit}}}, "misplaced:unanswered,misplaced merged_onto_moved_base", policy.NeedsPerson, "merge-refused", 1, false},
		"not merged":                {commits{laterCommit: {Message: "another change"}}, "abandoned:unanswered,abandoned; open:unanswered", policy.Merge, "", 2, false},
		"the branch was rewritten":  {commits{rewritten: {}}, "open:unanswered", policy.Hold, "merge-unsettled", 1, false},
		"there are too many":        {commits{tooMany: {}}, "open:unanswered", policy.Hold, "merge-unsettled", 1, false},
		"the base is gone":          {commits{baseGone: {}}, "open:unanswered", policy.Hold, "merge-unsettled", 1, false},
		"the branch cannot be read": {commits{unlistable: {}}, "open:unanswered", policy.Merge, "", 1, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := newMerging(t)
			m.doorstep.LoseAnswers(true)
			m.mustPoll(t)
			for sha, commit := range test.landed {
				m.commits[sha] = commit
			}
			m.base = laterCommit
			m.later(t, "6 minutes")
			if err := m.poll(t); (err != nil) != test.failed {
				t.Errorf("error = %v", err)
			}
			if got := m.latest(t); m.requests(t) != test.requests || len(m.doorstep.Asked()) != test.asked || !test.failed && (got.outcome != test.outcome || got.codes != test.codes) {
				t.Errorf("requests %s, decision %+v, asked %d times", m.requests(t), got, len(m.doorstep.Asked()))
			}
			if test.codes != "merge-unsettled" {
				return
			}
			comment, decisions := m.gitHub.comments[101], len(m.decisions(t))
			m.mustPoll(t)
			if !strings.Contains(comment, "close this pull request") || m.gitHub.comments[101] != comment || len(m.decisions(t)) != decisions {
				t.Errorf("comment = %s\nbefore %s", m.gitHub.comments[101], comment)
			}
			m.gitHub.pulls[0].Open = false
			m.options.GitHub = onlyOpen{m.gitHub}
			m.mustPoll(t)
			if got := m.requests(t); got != "refused:unanswered,refused pull_request_closed" {
				t.Errorf("requests after the pull request was closed: %s", got)
			}
		})
	}
}

func TestARequestForAnotherBranchIsLookedForThere(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	m.doorstep.LoseAnswers(true)
	m.mustPoll(t)
	if _, err := m.pool.Exec(t.Context(), `ALTER TABLE merge_requests DISABLE TRIGGER USER; UPDATE merge_requests SET base_branch = 'deploy'; ALTER TABLE merge_requests ENABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	m.later(t, "6 minutes")
	if err := m.poll(t); err == nil || !strings.Contains(err.Error(), "the commits of deploy") {
		t.Errorf("error = %v", err)
	}
}

func TestWhatBecameOfAClosedPullRequest(t *testing.T) {
	t.Parallel()

	merged := time.Now()
	byDoorstep := "Update web (#7)\n\nDoorstep-Approved-Head: " + head
	for name, test := range map[string]struct {
		pull   func(*github.PullRequest)
		commit *github.Commit
		want   string
		failed bool
	}{
		"merged by doorstep":        {nil, &github.Commit{Message: byDoorstep, Parents: []string{mainCommit}}, "merged:unanswered,merged", false},
		"merged by a person":        {nil, &github.Commit{Message: "by hand", Parents: []string{laterCommit}}, "merged:unanswered,merged", false},
		"onto another commit":       {nil, &github.Commit{Message: byDoorstep, Parents: []string{laterCommit}}, "misplaced:unanswered,misplaced merged_onto_moved_base", false},
		"into another branch":       {func(p *github.PullRequest) { p.BaseBranch = "deploy" }, &github.Commit{Message: byDoorstep, Parents: []string{mainCommit}}, "misplaced:unanswered,misplaced merged_into_wrong_base", false},
		"closed":                    {func(p *github.PullRequest) { p.MergedAt = nil }, nil, "refused:unanswered,refused pull_request_closed", false},
		"merged at another head":    {func(p *github.PullRequest) { p.HeadSHA = laterCommit }, nil, "refused:unanswered,refused pull_request_closed", false},
		"open after all":            {func(p *github.PullRequest) { p.Open = true }, nil, "open:unanswered", false},
		"the commit cannot be read": {nil, nil, "open:unanswered", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := newMerging(t)
			m.doorstep.LoseAnswers(true)
			m.mustPoll(t)
			pull := &m.gitHub.pulls[0]
			pull.Open, pull.MergedAt, pull.MergeCommit = false, &merged, strings.Repeat("e", 40)
			if test.pull != nil {
				test.pull(pull)
			}
			if test.commit != nil {
				m.commits[pull.MergeCommit] = *test.commit
			}
			m.options.GitHub = unlisted{m.gitHub}
			if err := m.poll(t); (err != nil) != test.failed {
				t.Errorf("error = %v", err)
			}
			if got := m.requests(t); got != test.want || len(m.doorstep.Asked()) != 1 {
				t.Errorf("requests %s, want %s; asked %d times", got, test.want, len(m.doorstep.Asked()))
			}
		})
	}
}

// unlisted has no open pull request.
type unlisted struct{ *fakeGitHub }

func (unlisted) OpenPullRequests(context.Context, string) ([]github.PullRequest, error) {
	return nil, nil
}

func TestAnUpdateThatWasTakenBackGoesToAPerson(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	m.mustPoll(t)
	m.comesAgain(t)
	if got := m.latest(t); got.number != 12 || got.outcome != policy.NeedsPerson || got.codes != "merged-before" || len(m.doorstep.Asked()) != 1 {
		t.Errorf("decision %+v, asked %d times", got, len(m.doorstep.Asked()))
	}
}

// comesAgain proposes the same commit under a new number and polls.
func (m *merging) comesAgain(t *testing.T) {
	t.Helper()
	again := m.gitHub.pulls[0]
	again.Number, again.Open, again.MergedAt, again.MergeCommit = 12, true, nil, ""
	m.gitHub.pulls[0].Open = false
	m.gitHub.pulls = append(m.gitHub.pulls, again)
	m.options.GitHub = onlyOpen{m.gitHub}
	m.approve(t, 12)
	m.doorstep.Open(repository+"#12", mergertest.Pull{Head: head, Base: mainCommit})
	m.mustPoll(t)
}

// onlyOpen lists the open pull requests only.
type onlyOpen struct{ *fakeGitHub }

func (o onlyOpen) OpenPullRequests(context.Context, string) ([]github.PullRequest, error) {
	var open []github.PullRequest
	for _, pull := range o.pulls {
		if pull.Open {
			open = append(open, pull)
		}
	}
	return open, nil
}

// TestARefusalAfterALostAnswerSettlesNothing loses the answer to a merge, has the repeat refused, and lets GitHub show the merge only then.
func TestARefusalAfterALostAnswerSettlesNothing(t *testing.T) {
	t.Parallel()

	for code, test := range map[string]struct {
		status  int
		outcome policy.Outcome
		codes   string
	}{
		"unauthorized":   {http.StatusUnauthorized, policy.Hold, "merge-refused"},
		"forbidden":      {http.StatusForbidden, policy.Hold, "merge-refused"},
		"not_found":      {http.StatusNotFound, policy.Hold, "merge-refused"},
		"checks_pending": {http.StatusConflict, policy.Hold, "merge-refused"},
		"path_protected": {http.StatusConflict, policy.NeedsPerson, "merge-refused"},
		"base_moved":     {http.StatusConflict, policy.Merge, ""},
	} {
		t.Run(code, func(t *testing.T) {
			t.Parallel()

			m := newMerging(t)
			m.doorstep.LoseAnswers(true)
			m.mustPoll(t)
			m.doorstep.LoseAnswers(false)
			m.doorstep.Before = func(writer http.ResponseWriter) bool {
				mergertest.Refuse(writer, test.status, code, "because")
				return true
			}
			m.mustPoll(t)
			first := m.latest(t)
			if got := m.requests(t); got != "open:unanswered,refused "+code || first.outcome != test.outcome || first.codes != test.codes {
				t.Errorf("requests %s, decision %+v", got, first)
			}
			if test.outcome != policy.Merge {
				comment := m.gitHub.comments[101]
				m.mustPoll(t)
				if len(m.doorstep.Asked()) != 2 || m.gitHub.comments[101] != comment || !strings.Contains(comment, "not known") {
					t.Errorf("asked %d times, comment %s\nbefore %s", len(m.doorstep.Asked()), m.gitHub.comments[101], comment)
				}
				m.later(t, "61 minutes")
				m.mustPoll(t)
				if asked := len(m.doorstep.Asked()); (asked == 3) != (test.outcome == policy.Hold) {
					t.Errorf("asked %d times after an hour", asked)
				}
			}
			m.doorstep.Before = nil
			merged, asked := time.Now(), len(m.doorstep.Asked())
			pull := &m.gitHub.pulls[0]
			pull.MergedAt, pull.MergeCommit = &merged, strings.Repeat("e", 40)
			m.commits[pull.MergeCommit] = github.Commit{Message: "Update\n\nDoorstep-Approved-Head: " + head, Parents: []string{mainCommit}}
			m.comesAgain(t)
			if got := m.latest(t); got.number != 12 || got.codes != "merged-before" || len(m.doorstep.Asked()) != asked || !strings.HasPrefix(m.requests(t), "merged:") {
				t.Errorf("requests %s, decision %+v, asked %d times", m.requests(t), got, len(m.doorstep.Asked())-asked)
			}
		})
	}
}

// TestARequestEndsWhenItsPullRequestMovesOn pushes a commit that is never approved after the answer was lost.
func TestARequestEndsWhenItsPullRequestMovesOn(t *testing.T) {
	t.Parallel()

	mergedAs := strings.Repeat("e", 40)
	byDoorstep := github.Commit{Message: "Update\n\nDoorstep-Approved-Head: " + head, Parents: []string{mainCommit}}
	for name, test := range map[string]struct {
		landed commits
		want   string
		failed bool
	}{
		"not merged":                {commits{laterCommit: {Message: "another change"}}, "abandoned:unanswered,abandoned", false},
		"the old commit is merged":  {commits{mergedAs: byDoorstep}, "merged:unanswered,merged", false},
		"the branch cannot be read": {commits{unlistable: {}}, "open:unanswered", true},
		"the branch was rewritten":  {commits{rewritten: {}}, "open:unanswered", false},
		"there are too many":        {commits{tooMany: {}}, "open:unanswered", false},
		"the base is gone":          {commits{baseGone: {}}, "open:unanswered", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := newMerging(t)
			m.doorstep.Before = func(writer http.ResponseWriter) bool {
				writer.WriteHeader(http.StatusBadGateway)
				return true
			}
			m.mustPoll(t)
			for sha, commit := range test.landed {
				m.commits[sha] = commit
			}
			m.gitHub.pulls[0].HeadSHA = laterCommit
			if err := m.poll(t); (err != nil) != test.failed {
				t.Errorf("error = %v", err)
			}
			if got := m.requests(t); got != test.want {
				t.Errorf("requests %s, want %s", got, test.want)
			}
		})
	}
}

// TestNothingIsAskedWhenAStepBeforeFails breaks each step on the way to a request.
func TestNothingIsAskedWhenAStepBeforeFails(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*merging){
		"the comment cannot be written": func(m *merging) { m.gitHub.failures["update"] = errDown },
		"the log cannot be read":        func(m *merging) { m.options.Merging.Log = brokenLog{m.database, "last"} },
		"earlier merges are unknown":    func(m *merging) { m.options.Merging.Log = brokenLog{m.database, "before"} },
		"refusals are unknown":          func(m *merging) { m.options.Merging.Log = brokenLog{m.database, "standing"} },
		"open requests are unknown":     func(m *merging) { m.options.Merging.Log = brokenLog{m.database, "open"} },
		"the request cannot be written": func(m *merging) { m.options.Merging.Log = brokenLog{m.database, "authorise"} },
		"there is no comment":           func(m *merging) { m.options.Comment = false },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := newMerging(t)
			if name == "there is no comment" {
				if _, err := m.pool.Exec(t.Context(), `UPDATE pull_requests SET comment_id = NULL, comment_digest = NULL`); err != nil {
					t.Fatal(err)
				}
			}
			change(m)
			if err := m.poll(t); err == nil || len(m.doorstep.Asked()) != 0 {
				t.Errorf("error = %v, asked %d times", err, len(m.doorstep.Asked()))
			}
		})
	}
}

type brokenLog struct {
	*store.Store
	broken string
}

func (b brokenLog) fail(step string) error {
	if b.broken == step {
		return errDown
	}
	return nil
}

func (b brokenLog) LastMergeRequest(ctx context.Context, subject facts.Subject) (store.MergeRequest, bool, error) {
	found, known, err := b.Store.LastMergeRequest(ctx, subject)
	return found, known, errors.Join(err, b.fail("last"))
}

func (b brokenLog) StandingRefusal(ctx context.Context, subject facts.Subject, passing []string) (store.MergeRequest, bool, error) {
	found, known, err := b.Store.StandingRefusal(ctx, subject, passing)
	return found, known, errors.Join(err, b.fail("standing"))
}

func (b brokenLog) MergedBefore(ctx context.Context, subject facts.Subject, update facts.Update) (int, bool, error) {
	number, unsettled, err := b.Store.MergedBefore(ctx, subject, update)
	return number, unsettled, errors.Join(err, b.fail("before"))
}

func (b brokenLog) OpenMergeRequests(ctx context.Context, name string) ([]store.MergeRequest, error) {
	found, err := b.Store.OpenMergeRequests(ctx, name)
	return found, errors.Join(err, b.fail("open"))
}

func (b brokenLog) AuthoriseMerge(ctx context.Context, lease store.Lease, decision int64, base string, request merger.Request, updates []facts.Update, notMerged int64) (store.MergeAttempt, error) {
	if err := b.fail("authorise"); err != nil {
		return store.MergeAttempt{}, err
	}
	return b.Store.AuthoriseMerge(ctx, lease, decision, base, request, updates, notMerged)
}

// asking records how old an answer of a registry may be.
type asking struct {
	*fakeReleases
	ages []time.Duration
}

func (a *asking) Resolve(ctx context.Context, update facts.Update, maxAge time.Duration) (facts.Release, error) {
	a.ages = append(a.ages, maxAge)
	return a.fakeReleases.Resolve(ctx, update, maxAge)
}

func TestEverythingIsReadAgainBeforeAMergeIsAskedFor(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	releases := &asking{fakeReleases: m.releases}
	m.options.Releases = releases
	m.mustPoll(t)
	if got := fmt.Sprint(releases.ages); got != "[30m0s 0s]" {
		t.Errorf("ages = %s", got)
	}
	m = newMerging(t)
	before := len(m.decisions(t))
	m.options.Releases = &changing{fakeReleases: m.releases}
	m.mustPoll(t)
	if got := m.decisions(t)[before:]; len(got) != 2 || got[0].outcome != policy.Merge || got[1].outcome != policy.NeedsPerson || len(m.doorstep.Asked()) != 0 {
		t.Errorf("decisions %+v, asked %d times", got, len(m.doorstep.Asked()))
	}
}

// changing serves something else as soon as it is really asked.
type changing struct{ *fakeReleases }

func (c *changing) Resolve(_ context.Context, _ facts.Update, maxAge time.Duration) (facts.Release, error) {
	release := c.release
	if maxAge == 0 {
		release.Content = facts.ContentDiffers
	}
	return release, nil
}

func TestARefusalIsOnlyForItsCommitAndBranch(t *testing.T) {
	t.Parallel()

	for _, column := range []string{"head_sha", "base_branch"} {
		m := newMerging(t)
		m.doorstep.Before = func(writer http.ResponseWriter) bool {
			mergertest.Refuse(writer, http.StatusConflict, "author_not_allowed", "no")
			return true
		}
		m.mustPoll(t)
		if _, err := m.pool.Exec(t.Context(), `ALTER TABLE merge_requests DISABLE TRIGGER USER; UPDATE merge_requests SET `+column+` = 'another'; ALTER TABLE merge_requests ENABLE TRIGGER USER`); err != nil {
			t.Fatal(err)
		}
		m.mustPoll(t)
		if asked := len(m.doorstep.Asked()); asked != 2 {
			t.Errorf("%s: asked %d times", column, asked)
		}
	}
}

// answering gives a fixed answer after doing something.
type answering struct {
	answer merger.Answer
	act    func(context.Context)
}

func (a answering) Ask(ctx context.Context, _ merger.Request) (merger.Answer, error) {
	a.act(ctx)
	return a.answer, nil
}

// brief is an approval that ends soon.
type brief struct{ *store.Store }

func (b brief) Verdict(ctx context.Context, subject facts.Subject) (*review.Verdict, error) {
	verdict, err := b.Store.Verdict(ctx, subject)
	verdict.ExpiresAt = time.Now().Add(30 * time.Second)
	return verdict, err
}

func TestARequestEndsWithItsApproval(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	m.options.Verdicts = brief{m.database}
	var left time.Duration
	m.options.Merging.Merger = answering{merger.Answer{State: merger.Merged}, func(ctx context.Context) {
		end, _ := ctx.Deadline()
		left = time.Until(end)
	}}
	m.mustPoll(t)
	if left <= 0 || left > 30*time.Second {
		t.Errorf("the request may take %s", left)
	}
}

func TestAnAnswerIsKeptWhenPeepholeStops(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	ctx, stop := context.WithCancel(t.Context())
	m.options.Merging.Merger = answering{merger.Answer{State: merger.Merged}, func(context.Context) { stop() }}
	_ = controller.New(m.options).Poll(ctx)
	if got := m.requests(t); got != "merged:merged" {
		t.Errorf("requests = %s", got)
	}
}

func rejecting(code string) func(http.ResponseWriter) bool {
	return func(writer http.ResponseWriter) bool {
		mergertest.Refuse(writer, http.StatusConflict, code, "because")
		return true
	}
}

// TestWhatGoesToAPersonStaysThere comes back to a commit that doorstep refused for good.
func TestWhatGoesToAPersonStaysThere(t *testing.T) {
	t.Parallel()

	for name, detour := range map[string]string{
		"another head in between":   `UPDATE merge_requests SET state = state WHERE false`,
		"another branch in between": `UPDATE merge_requests SET state = state WHERE false`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := newMerging(t)
			m.doorstep.Before = rejecting("path_protected")
			m.mustPoll(t)
			column := map[string]string{"another head in between": "head_sha", "another branch in between": "base_branch"}[name]
			if _, err := m.pool.Exec(t.Context(), detour+`; ALTER TABLE merge_requests DISABLE TRIGGER USER;
				INSERT INTO merge_requests (decision_id, repository, number, head_sha, base_branch, base_sha, policy_version, migration, reason, evidence_url, updates, state)
				SELECT decision_id, repository, number, head_sha, base_branch, base_sha, policy_version, migration, reason, evidence_url, updates, 'refused' FROM merge_requests;
				UPDATE merge_requests SET `+column+` = 'another' WHERE id = (SELECT max(id) FROM merge_requests); ALTER TABLE merge_requests ENABLE TRIGGER USER`); err != nil {
				t.Fatal(err)
			}
			m.mustPoll(t)
			if got := m.latest(t); got.outcome != policy.NeedsPerson || got.codes != "merge-refused" || len(m.doorstep.Asked()) != 1 {
				t.Errorf("decision %+v, asked %d times", got, len(m.doorstep.Asked()))
			}
		})
	}
}

func TestANewNumberDoesNotAskAgainForACommitOfAPerson(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	m.doorstep.Before = rejecting("path_protected")
	m.mustPoll(t)
	m.gitHub.pulls[0].Number = 12
	m.approve(t, 12)
	m.mustPoll(t)
	if got := m.latest(t); got.number != 12 || got.outcome != policy.NeedsPerson || got.codes != "merge-refused" || len(m.doorstep.Asked()) != 1 {
		t.Errorf("decision %+v, asked %d times", got, len(m.doorstep.Asked()))
	}
}

// gone cannot read one closed pull request.
type gone struct{ *fakeGitHub }

func (g gone) PullRequest(ctx context.Context, name string, number int) (github.PullRequest, error) {
	if number == 3 {
		return github.PullRequest{}, github.ErrNotFound
	}
	return g.fakeGitHub.PullRequest(ctx, name, number)
}

func TestARequestThatCannotBeSettledStopsNothingElse(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	m.doorstep.LoseAnswers(true)
	m.mustPoll(t)
	if _, err := m.pool.Exec(t.Context(), `ALTER TABLE merge_requests DISABLE TRIGGER USER; UPDATE merge_requests SET number = 3; ALTER TABLE merge_requests ENABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	m.options.GitHub = gone{m.gitHub}
	before := len(m.decisions(t))
	if err := m.poll(t); err == nil || len(m.decisions(t)) == before {
		t.Errorf("error = %v, %d new decisions", err, len(m.decisions(t))-before)
	}
	if got := m.latest(t); got.outcome != policy.Hold || got.codes != "merge-unsettled" || len(m.doorstep.Asked()) != 1 {
		t.Errorf("decision %+v, asked %d times", got, len(m.doorstep.Asked()))
	}
}

func TestAMergeByAPersonIsCalledThat(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	m.doorstep.Open(pullSeven, mergertest.Pull{Head: head, Base: laterCommit, MergeCommit: laterCommit, MergedOnto: laterCommit})
	m.commits[laterCommit] = github.Commit{Message: "by hand"}
	m.mustPoll(t)
	if text := m.gitHub.comments[101]; strings.Contains(text, "doorstep merged") || !strings.Contains(text, "somebody else merged this as "+laterCommit) {
		t.Errorf("comment = %s", text)
	}
	m.gitHub.pulls[0].Number, m.gitHub.pulls[0].HeadSHA = 12, head
	m.doorstep.Open(repository+"#12", mergertest.Pull{Head: head, Base: mainCommit})
	if number, _, err := m.database.MergedBefore(t.Context(), facts.Subject{Repository: repository, Number: 12}, facts.Update{Datasource: facts.Container, Package: "registry.example/web", NewVersion: "1.2.4", NewDigest: "sha256:" + strings.Repeat("b", 64), Files: []string{"deploy/values.yaml"}}); err != nil || number != 0 {
		t.Errorf("merged before in #%d, %v", number, err)
	}
}

// TestABaseThatMovedAfterALostAnswer gets base_moved for a request whose first answer was lost, which can mean that it was merged.
func TestABaseThatMovedAfterALostAnswer(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	m.doorstep.LoseAnswers(true)
	m.mustPoll(t)
	m.doorstep.LoseAnswers(false)
	m.doorstep.Before = rejecting("base_moved")
	m.mustPoll(t)
	if got := m.requests(t); got != "open:unanswered,refused base_moved" || m.latest(t).outcome != policy.Merge {
		t.Errorf("requests = %s, decision %+v", got, m.latest(t))
	}
	m.mustPoll(t)
	if asked := len(m.doorstep.Asked()); asked != 3 {
		t.Errorf("asked %d times, want the same again at every poll", asked)
	}
}

func TestAMergeThatGitHubDoesNotShowYetIsNoPersonsTask(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	for range 2 {
		m.mustPoll(t)
	}
	if got := m.latest(t); got.outcome != policy.Hold || got.codes != "merge-refused" || len(m.doorstep.Asked()) != 1 {
		t.Errorf("decision %+v, asked %d times", got, len(m.doorstep.Asked()))
	}
	m.later(t, "61 minutes")
	m.mustPoll(t)
	if got := m.latest(t); got.outcome != policy.NeedsPerson || got.codes != "merge-refused" || len(m.doorstep.Asked()) != 1 {
		t.Errorf("an hour later: decision %+v, asked %d times", got, len(m.doorstep.Asked()))
	}
}

// exhausted reaches the rate limit when it is asked for a pull request that is not listed.
type exhausted struct{ *fakeGitHub }

func (e exhausted) PullRequest(ctx context.Context, name string, number int) (github.PullRequest, error) {
	if number == 3 {
		return github.PullRequest{}, &github.RateLimitError{Until: time.Now().Add(time.Minute)}
	}
	return e.fakeGitHub.PullRequest(ctx, name, number)
}

func TestTheRateLimitStopsTheSettlingToo(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	m.doorstep.LoseAnswers(true)
	m.mustPoll(t)
	if _, err := m.pool.Exec(t.Context(), `ALTER TABLE merge_requests DISABLE TRIGGER USER; UPDATE merge_requests SET number = 3; ALTER TABLE merge_requests ENABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	m.options.GitHub = exhausted{m.gitHub}
	before := len(m.decisions(t))
	var limited *github.RateLimitError
	if err := m.poll(t); !errors.As(err, &limited) || len(m.decisions(t)) != before {
		t.Errorf("error = %v, %d new decisions", err, len(m.decisions(t))-before)
	}
}
