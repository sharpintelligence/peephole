package controller_test

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const (
	repository = "acme/shop"
	botID      = 4242
	head       = "1111111111111111111111111111111111111111"
	policyText = `
version: 1
update_bot: {id: 4242, login: "update-bot[bot]"}
required_checks: {acme/shop: [{name: test, app_id: 15368}]}
rules:
  - {name: all, datasources: [docker], packages: ["**"], paths: ["**"], kinds: [patch], soak: 7d}
`
)

var errDown = errors.New("down")

type fakeGitHub struct {
	mutex        sync.Mutex
	pulls        []github.PullRequest
	gone         []github.PullRequest
	comparison   github.Comparison
	pushes       []facts.Push
	checks       []facts.Check
	comments     map[int64]string
	updates      []int64
	created      int
	updated      int
	reads        int
	goneReads    int
	lists        int
	afterRead    func(reads int, pull *github.PullRequest)
	afterList    func()
	failures     map[string]error
	contents     map[string]string
	modes        map[string]string
	contentReads int
}

func newGitHub() *fakeGitHub {
	mergeable := true
	bot := facts.Account{ID: botID, Login: "update-bot[bot]"}
	return &fakeGitHub{
		pulls: []github.PullRequest{
			{
				Number: 7, Title: "Update web to v1.2.4", Open: true, Mergeable: &mergeable, Author: bot, HeadSHA: head, HeadBranch: "bot/web", HeadRepository: repository,
				BaseSHA: "base", BaseBranch: "main", BaseRepository: repository, DefaultBranch: "main", Commits: 1, ChangedFiles: 1,
			},
			{Number: 8, Title: "A person's work", Open: true, Author: facts.Account{ID: 777, Login: "person"}},
		},
		comparison: github.Comparison{
			MergeBase: "fork",
			Commits:   []facts.Commit{{SHA: head, Verified: true, Origin: facts.OriginForge, Author: botID}},
			Files:     []change.File{{Path: "deploy/values.yaml", SHA: head + " deploy/values.yaml", Status: "modified"}},
		},
		pushes:   []facts.Push{{Actor: bot, Action: "branch_creation", After: head}},
		checks:   []facts.Check{{Name: "test", AppID: 15368, State: facts.CheckPassed}},
		comments: map[int64]string{1: "### peephole: safe to merge\nwritten by somebody else"},
		failures: map[string]error{},
		contents: map[string]string{"fork deploy/values.yaml": webImage("1.2.3", "a"), head + " deploy/values.yaml": webImage("1.2.4", "b")},
	}
}

func webImage(version, letter string) string {
	return "image: registry.example/web:" + version + "@sha256:" + strings.Repeat(letter, 64) + "\n"
}

func (f *fakeGitHub) OpenPullRequests(context.Context, string) ([]github.PullRequest, error) {
	f.lists++
	if f.afterList != nil {
		f.afterList()
	}
	return f.pulls, f.failures["list"]
}

func (f *fakeGitHub) PullRequest(_ context.Context, _ string, number int) (github.PullRequest, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if index := slices.IndexFunc(f.gone, func(pull github.PullRequest) bool { return pull.Number == number }); index >= 0 {
		f.goneReads++
		return f.gone[index], f.failures["read gone"]
	}
	f.reads++
	index := slices.IndexFunc(f.pulls, func(pull github.PullRequest) bool { return pull.Number == number })
	if index < 0 {
		return github.PullRequest{}, github.ErrNotFound
	}
	pull := f.pulls[index]
	if f.afterRead != nil {
		f.afterRead(f.reads, &pull)
	}
	if f.reads%2 == 0 {
		return pull, f.failures["reread"]
	}
	return pull, f.failures["read"]
}

func (f *fakeGitHub) Compare(context.Context, string, string, string) (github.Comparison, error) {
	return f.comparison, f.failures["compare"]
}

// Tree lists the files of contents. The object of a file is named after its commit and path.
func (f *fakeGitHub) Tree(_ context.Context, _, commit string) ([]github.TreeEntry, error) {
	var entries []github.TreeEntry
	for object := range f.contents {
		if path, found := strings.CutPrefix(object, commit+" "); found {
			entries = append(entries, github.TreeEntry{Path: path, Mode: cmp.Or(f.modes[object], github.ModeFile), SHA: object})
		}
	}
	return entries, f.failures["tree "+commit]
}

func (f *fakeGitHub) Blob(_ context.Context, _, object string) ([]byte, error) {
	commit, _, _ := strings.Cut(object, " ")
	if err := f.failures["content "+commit]; err != nil {
		return nil, err
	}
	f.contentReads++
	return []byte(f.contents[object]), nil
}

func (f *fakeGitHub) Pushes(context.Context, string, string) ([]facts.Push, error) {
	return f.pushes, f.failures["pushes"]
}

func (f *fakeGitHub) Checks(context.Context, string, string) ([]facts.Check, error) {
	return f.checks, f.failures["checks"]
}

func (f *fakeGitHub) CreateComment(_ context.Context, _ string, _ int, text string) (int64, error) {
	if err := f.failures["create"]; err != nil {
		return 0, err
	}
	f.created++
	id := int64(100 + f.created)
	f.comments[id] = text
	return id, nil
}

func (f *fakeGitHub) UpdateComment(_ context.Context, _ string, id int64, text string) error {
	f.updates = append(f.updates, id)
	if err := f.failures["update"]; err != nil {
		return err
	}
	if _, found := f.comments[id]; !found {
		return github.ErrNotFound
	}
	f.updated++
	f.comments[id] = text
	return nil
}

func (f *fakeGitHub) Remaining() int { return 4000 }

type fakeReleases struct {
	release facts.Release
	err     error
}

func (f *fakeReleases) Resolve(context.Context, facts.Update, time.Duration) (facts.Release, error) {
	return f.release, f.err
}

type scan struct {
	err error
}

func (scan) Name() string { return "advisory scan" }

func (s scan) Enrich(_ context.Context, snapshot *facts.Snapshot) error {
	snapshot.Advisories = &facts.AdvisoryReport{}
	for _, update := range snapshot.Updates {
		snapshot.Advisories.Updates = append(snapshot.Advisories.Updates, facts.UpdateAdvisories{Update: update.Key(), Scanner: "test", DataFrom: time.Now()})
	}
	return s.err
}

type verdicts struct {
	recommendation review.Recommendation
	err            error
}

func (v verdicts) Verdict(_ context.Context, subject facts.Subject) (*review.Verdict, error) {
	return &review.Verdict{Subject: subject, Recommendation: v.recommendation, Model: "test-model", ExpiresAt: time.Now().Add(time.Hour)}, v.err
}

type fixture struct {
	database *store.Store
	gitHub   *fakeGitHub
	releases *fakeReleases
	options  controller.Options
	registry *metrics.Registry
	pool     *pgxpool.Pool
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	database, databaseURL := storetest.OpenWithURL(t)
	rules, err := policy.Parse([]byte(policyText))
	if err != nil {
		t.Fatal(err)
	}
	published := time.Now().Add(-30 * 24 * time.Hour)
	f := &fixture{
		database: database,
		gitHub:   newGitHub(),
		releases: &fakeReleases{release: facts.Release{Availability: facts.Available, PublishedAt: &published, CheckedAt: time.Now().Add(time.Hour), Content: facts.ContentMatches, ServedDigest: "sha256:" + strings.Repeat("b", 64), TagsListed: true}},
		registry: &metrics.Registry{},
		pool:     storetest.Pool(t, databaseURL),
	}
	f.options = controller.Options{
		GitHub: f.gitHub, Releases: f.releases, Store: database, Policy: rules, Verdicts: review.None{}, Enrichers: []controller.Enricher{scan{}},
		Repositories: []string{repository}, Interval: time.Minute, Comment: true, Owner: "me", Build: "test",
		Logger: slog.New(slog.DiscardHandler), Metrics: f.registry, Now: time.Now,
	}
	return f
}

// soaked makes everything the ledger knows old enough.
func (f *fixture) soaked(t *testing.T) {
	t.Helper()
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(t.Context(), `UPDATE soak_ledger SET first_seen_at = now() - interval '8 days'`); err != nil {
		t.Fatal(err)
	}
}

// aged makes everything the ledger knows older by some time.
func (f *fixture) aged(t *testing.T, duration time.Duration) {
	t.Helper()
	for _, statement := range []string{`
		UPDATE soak_ledger SET first_seen_at = first_seen_at - $1::interval, last_seen_at = last_seen_at - $1::interval,
			pushed_at = pushed_at - $1::interval, returned_at = returned_at - $1::interval`, `
		UPDATE soak_ledger_gone SET first_seen_at = first_seen_at - $1::interval, last_seen_at = last_seen_at - $1::interval,
			returned_at = returned_at - $1::interval`} {
		if _, err := f.pool.Exec(t.Context(), statement, duration); err != nil {
			t.Fatal(err)
		}
	}
}

func (f *fixture) latest(t *testing.T) logged {
	t.Helper()
	all := f.decisions(t)
	if len(all) == 0 {
		t.Fatal("no decision was recorded")
	}
	return all[len(all)-1]
}

type logged struct {
	number      int
	outcome     policy.Outcome
	codeOutcome policy.Outcome
	codes       string
}

func (f *fixture) decisions(t *testing.T) []logged {
	t.Helper()
	rows, err := f.pool.Query(t.Context(), `SELECT number, outcome, code_outcome, (SELECT coalesce(string_agg(DISTINCT reason->>'code', ' '), '') FROM jsonb_array_elements(reasons) reason) FROM decisions ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var found []logged
	for rows.Next() {
		var entry logged
		if err := rows.Scan(&entry.number, &entry.outcome, &entry.codeOutcome, &entry.codes); err != nil {
			t.Fatal(err)
		}
		found = append(found, entry)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return found
}

func TestShadowModeShowsWhatTheCodeConcluded(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.options.Comment = false
	f.soaked(t)
	f.options.Comment, f.options.Metrics = true, f.registry
	watcher := controller.New(f.options)
	for range 3 {
		if err := watcher.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	want := []logged{{7, policy.Hold, policy.Hold, "soaking verdict-missing"}, {7, policy.Hold, policy.Merge, "verdict-missing"}}
	if got := f.decisions(t); !slices.Equal(got, want) {
		t.Errorf("decisions = %+v, want only %+v", got, want)
	}
	if f.gitHub.created != 1 || f.gitHub.updated != 0 {
		t.Errorf("%d comments were created and %d updated, want one and none", f.gitHub.created, f.gitHub.updated)
	}
	if !strings.Contains(f.gitHub.comments[101], "The code checks alone say: **safe to merge**") {
		t.Errorf("comment = %s", f.gitHub.comments[101])
	}

	recorder := httptest.NewRecorder()
	f.registry.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	for _, line := range []string{
		`peephole_polls_total{repository="acme/shop",result="ok"} 3`, `peephole_pull_requests{repository="acme/shop",outcome="hold"} 1`,
		`peephole_pull_requests{repository="acme/shop",outcome="merge"} 0`, `peephole_decisions_recorded_total{outcome="hold"} 1`,
		`peephole_github_requests_remaining 4000`, `peephole_last_successful_poll_timestamp_seconds{repository="acme/shop"} `,
	} {
		if !strings.Contains(recorder.Body.String(), line) {
			t.Errorf("metrics are missing %s in\n%s", line, recorder.Body.String())
		}
	}
}

func TestBothKeysAreRecordedButNothingIsMerged(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.soaked(t)
	f.options.Verdicts = verdicts{recommendation: review.Approve}
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.latest(t); got.outcome != policy.Merge {
		t.Errorf("decision = %+v, want merge", got)
	}
	var model string
	var facts int
	if err := f.pool.QueryRow(t.Context(), `SELECT model, jsonb_array_length(facts->'commits') FROM decisions ORDER BY id DESC LIMIT 1`).Scan(&model, &facts); err != nil || model != "test-model" || facts != 1 {
		t.Errorf("model %q, %d commits, %v", model, facts, err)
	}
	if !strings.Contains(f.gitHub.comments[101], "peephole merges nothing") {
		t.Errorf("comment = %s", f.gitHub.comments[101])
	}
}

func TestAnUpdateOfTheSecondBotIsJudged(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	other := facts.Account{ID: 778, Login: "other-bot[bot]"}
	f.options.Policy.UpdateBots, f.options.Policy.UpdateBot = []policy.Bot{*f.options.Policy.UpdateBot, {ID: other.ID, Login: other.Login}}, nil
	f.gitHub.pulls = f.gitHub.pulls[:1]
	f.gitHub.pulls[0].Author, f.gitHub.pushes[0].Actor, f.gitHub.comparison.Commits[0].Author = other, other, other.ID
	f.soaked(t)
	f.options.Verdicts = verdicts{recommendation: review.Approve}
	mustPoll(t, controller.New(f.options))
	if got := f.latest(t); got.outcome != policy.Merge {
		t.Errorf("decision = %+v, want merge", got)
	}
}

type rollback struct{}

func (rollback) Name() string { return "rollback analysis" }

func (rollback) Enrich(_ context.Context, snapshot *facts.Snapshot) error {
	snapshot.Rollback = facts.NewRollbackReport()
	return nil
}

// TestTheVerdictRaisesTheRiskOfWhatThePolicySettled has no rendering, so the
// report comes from the policy alone.
func TestTheVerdictRaisesTheRiskOfWhatThePolicySettled(t *testing.T) {
	t.Parallel()

	for verdict, want := range map[review.Source]string{review.None{}: "reversible", verdicts{recommendation: review.Approve}: "unknown"} {
		f := newFixture(t)
		parsed, err := policy.Parse([]byte(strings.Replace(policyText, "soak: 7d", "soak: 7d, deploys_nothing: true", 1)))
		if err != nil {
			t.Fatal(err)
		}
		f.gitHub.pulls, f.options.Policy, f.options.Verdicts = f.gitHub.pulls[:1], parsed, verdict
		mustPoll(t, controller.New(f.options))
		var result string
		if err := f.pool.QueryRow(t.Context(), `SELECT facts->'rollback'->>'result' FROM decisions ORDER BY id DESC LIMIT 1`).Scan(&result); err != nil || result != want {
			t.Errorf("result = %q (%v), want %q", result, err, want)
		}
	}
}

func TestTheVerdictRaisesTheRiskOfARollback(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.options.Enrichers = append(f.options.Enrichers, rollback{})
	for verdict, want := range map[review.Source]string{review.None{}: "reversible", verdicts{recommendation: review.Approve}: "unknown"} {
		f.options.Verdicts = verdict
		if err := controller.New(f.options).Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		var result string
		if err := f.pool.QueryRow(t.Context(), `SELECT facts->'rollback'->>'result' FROM decisions ORDER BY id DESC LIMIT 1`).Scan(&result); err != nil || result != want {
			t.Errorf("with %T: the log says %q, want %q, %v", verdict, result, want, err)
		}
	}
}

func TestIncompleteDataHolds(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*fixture){
		"commits":              func(f *fixture) { f.gitHub.failures["compare"] = errDown },
		"old tree":             func(f *fixture) { f.gitHub.failures["tree fork"] = errDown },
		"new tree":             func(f *fixture) { f.gitHub.failures["tree "+head] = errDown },
		"other object":         func(f *fixture) { f.gitHub.comparison.Files[0].SHA = "another" },
		"file not in the tree": func(f *fixture) { delete(f.gitHub.contents, head+" deploy/values.yaml") },
		"pushes":               func(f *fixture) { f.gitHub.failures["pushes"] = github.ErrIncomplete },
		"checks":               func(f *fixture) { f.gitHub.failures["checks"] = errDown },
		"commit count":         func(f *fixture) { f.gitHub.pulls[0].Commits = 2 },
		"file count":           func(f *fixture) { f.gitHub.pulls[0].ChangedFiles = 2 },
		"diff":                 func(f *fixture) { f.gitHub.contents[head+" deploy/values.yaml"] = "" },
		"advisory scan":        func(f *fixture) { f.options.Enrichers = []controller.Enricher{scan{err: errDown}} },
		"verdict":              func(f *fixture) { f.options.Verdicts = verdicts{recommendation: review.Approve, err: errDown} },
		"too many updates":     func(f *fixture) { manyUpdates(f.gitHub) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			f.options.Verdicts = verdicts{recommendation: review.Approve}
			change(f)
			if err := controller.New(f.options).Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			got := f.decisions(t)
			if len(got) != 1 || got[0].codeOutcome == policy.Merge || !strings.Contains(got[0].codes, "incomplete-data") {
				t.Errorf("decisions = %+v, want one refusal for incomplete data", got)
			}
		})
	}
}

func manyUpdates(gitHub *fakeGitHub) {
	const count = 201
	var before, after strings.Builder
	for index := range count {
		name := "- image: a" + strings.Repeat("x", index)
		before.WriteString(name + ":1.0.0\n")
		after.WriteString(name + ":1.0.1\n")
	}
	gitHub.contents = map[string]string{"fork deploy/values.yaml": before.String(), head + " deploy/values.yaml": after.String()}
}

// TestOnlyRegularFilesAreRead changes what the path is in git. The text a
// path leads to is a genuine update each time.
func TestOnlyRegularFilesAreRead(t *testing.T) {
	t.Parallel()

	const link, submodule = "120000", "160000"
	for name, test := range map[string]struct {
		before, after string
		reads         int
	}{
		"plain files":       {github.ModeFile, github.ModeFile, 2},
		"executable files":  {github.ModeExecutable, github.ModeExecutable, 2},
		"link moved":        {link, link, 0},
		"link becomes file": {link, github.ModeFile, 0},
		"file becomes link": {github.ModeFile, link, 0},
		"submodule":         {submodule, submodule, 0},
		"mode changed":      {github.ModeFile, github.ModeExecutable, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			f.gitHub.modes = map[string]string{"fork deploy/values.yaml": test.before, head + " deploy/values.yaml": test.after}
			f.soaked(t)
			if err := controller.New(f.options).Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			want := map[bool]policy.Outcome{true: policy.Merge, false: policy.NeedsPerson}[test.reads > 0]
			if got := f.latest(t); got.codeOutcome != want || f.gitHub.contentReads != 2*test.reads {
				t.Errorf("decision = %+v after %d reads", got, f.gitHub.contentReads)
			}
		})
	}
}

func TestFilesAreReadOnce(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	watcher := controller.New(f.options)
	for range 3 {
		if err := watcher.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if f.gitHub.contentReads != 2 {
		t.Errorf("%d reads of one file at two commits, want two", f.gitHub.contentReads)
	}
}

func TestPackageFilesAreLoggedWithTheBotsWordsAsEvidence(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.soaked(t)
	f.gitHub.pulls[0].Title, f.gitHub.pulls[0].Description = "Update ui to v1.2.4", "Moves **ui**. "+strings.Repeat("é", facts.MaxDescription)
	f.gitHub.comparison.Files = []change.File{{Path: "web/package-lock.json", Status: "modified", Patch: "@@ -1 +1 @@\n-a\n+b"}}
	f.gitHub.comparison.MergeBase = "another"
	f.options.Verdicts = verdicts{recommendation: review.Approve}
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.latest(t); got.outcome != policy.NeedsPerson || got.codes != "no-update package-file unexpected-change" {
		t.Errorf("decision = %+v", got)
	}
	var files, description string
	if err := f.pool.QueryRow(t.Context(), `SELECT facts->>'files', facts->>'unverified_description' FROM decisions ORDER BY id DESC LIMIT 1`).Scan(&files, &description); err != nil || files != `["web/package-lock.json"]` || !strings.HasPrefix(description, "Moves **ui**. é") || len(description) > facts.MaxDescription {
		t.Errorf("files %s, description of %d bytes, %v", files, len(description), err)
	}
	if text := f.gitHub.comments[101]; !strings.Contains(text, "package-file (needs a person): `web/package-lock.json: no check covers this lock file yet: a person has to see which packages it moves, where each comes from, how old each release is and whether it has known vulnerabilities`") || !strings.Contains(text, "not verified") {
		t.Errorf("comment = %s", text)
	}
}

// TestAnApprovalAgesFromTheFirstRead lets time pass with every read. The
// approval must count from before the first one.
func TestAnApprovalAgesFromTheFirstRead(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.soaked(t)
	f.options.Verdicts = verdicts{recommendation: review.Approve}
	started := time.Now().Add(time.Minute)
	var passed atomic.Int64
	f.options.Now = func() time.Time { return started.Add(time.Duration(passed.Load())) }
	f.gitHub.afterRead = func(int, *github.PullRequest) { passed.Add(int64(2 * time.Minute)) }
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	var collected, expires time.Time
	if err := f.pool.QueryRow(t.Context(), `SELECT (facts->>'collected_at')::timestamptz, expires_at FROM decisions ORDER BY id DESC LIMIT 1`).Scan(&collected, &expires); err != nil {
		t.Fatal(err)
	}
	if collected.Sub(started).Abs() > time.Millisecond || expires.Sub(started.Add(15*time.Minute)).Abs() > time.Millisecond {
		t.Errorf("started %v, collected %v, expires %v", started, collected, expires)
	}
}

func TestSoakStartsWhenTheRegistryServesTheContent(t *testing.T) {
	t.Parallel()

	genuine := newFixture(t).releases.release
	for name, early := range map[string]facts.Release{
		"missing":       {Availability: facts.Missing, Content: facts.ContentUnverified},
		"unreachable":   {Availability: facts.Unreachable, Content: facts.ContentUnverified},
		"other content": {Availability: facts.Available, Content: facts.ContentDiffers},
		"not compared":  {Availability: facts.Available, Content: facts.ContentUnverified},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			f.releases.release = early
			f.soaked(t)
			f.releases.release = genuine
			if err := controller.New(f.options).Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := f.latest(t); !strings.Contains(got.codes, "soaking") {
				t.Errorf("decision = %+v, want a soak that has just begun", got)
			}
		})
	}
}

func TestPublishingLaterThanFirstSightRestartsTheSoak(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.soaked(t)
	recently := time.Now().Add(-time.Hour)
	f.releases.release.PublishedAt = &recently
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.latest(t); !strings.Contains(got.codes, "soaking") {
		t.Errorf("decision = %+v, want soaking", got)
	}
}

func TestRegistryFailureHolds(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.releases.release, f.releases.err = facts.Release{Availability: facts.Unreachable}, errDown
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.decisions(t); len(got) != 1 || !strings.Contains(got[0].codes, "registry-unreachable") {
		t.Errorf("decisions = %+v", got)
	}
}

func TestBranchInAForkIsNotAskedForPushes(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.gitHub.pulls[0].HeadRepository = "fork/shop"
	f.gitHub.failures["pushes"] = errDown
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.decisions(t); len(got) != 1 || got[0].outcome != policy.NeedsPerson || !strings.Contains(got[0].codes, "foreign-repository") || strings.Contains(got[0].codes, "incomplete") {
		t.Errorf("decisions = %+v", got)
	}
}

func TestTitleIsCheckedAgainstTheDiff(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.gitHub.pulls[0].Title = "Update web to v1.2.5"
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.decisions(t); len(got) != 1 || !strings.Contains(got[0].codes, "title-mismatch") {
		t.Errorf("decisions = %+v", got)
	}
}

func TestPullRequestThatMovesIsNotDecided(t *testing.T) {
	t.Parallel()

	for name, move := range map[string]func(*github.PullRequest){
		"push":           func(pull *github.PullRequest) { pull.HeadSHA = "moved" },
		"new base":       func(pull *github.PullRequest) { pull.BaseBranch = "release" },
		"base rewritten": func(pull *github.PullRequest) { pull.BaseSHA = "moved" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			f.gitHub.afterRead = func(reads int, pull *github.PullRequest) {
				if reads == 2 {
					move(pull)
				}
			}
			watcher := controller.New(f.options)
			if err := watcher.Poll(t.Context()); err == nil {
				t.Error("no error for a pull request that moved")
			}
			if got := f.decisions(t); len(got) != 0 {
				t.Errorf("decisions = %+v, want none", got)
			}
			if err := watcher.Poll(t.Context()); err != nil || len(f.decisions(t)) != 1 {
				t.Errorf("the next poll did not decide: %v", err)
			}
		})
	}
}

func TestErrorsThatStopTheExamination(t *testing.T) {
	t.Parallel()

	limited := &github.RateLimitError{Until: time.Now().Add(time.Hour)}
	for _, step := range []string{"list", "read", "reread", "compare", "pushes", "checks", "releases", "scan", "create"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			f.gitHub.failures[step] = limited
			if step == "releases" {
				f.releases.err = limited
			}
			if step == "scan" {
				f.options.Enrichers = []controller.Enricher{scan{err: limited}}
			}
			f.options.Repositories = []string{repository, "acme/second"}
			err := controller.New(f.options).Poll(t.Context())
			if !errors.Is(err, limited) {
				t.Errorf("error = %v, want the rate limit", err)
			}
			want := 0
			if step == "create" {
				want = 1
			}
			if got := f.decisions(t); len(got) != want {
				t.Errorf("decisions = %+v, want %d", got, want)
			}
		})
	}
}

func TestAFailingPullRequestDoesNotStopTheOthers(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	second := f.gitHub.pulls[0]
	second.Number = 9
	f.gitHub.pulls = append(f.gitHub.pulls, second)
	f.gitHub.afterRead = func(reads int, pull *github.PullRequest) {
		if reads == 2 {
			pull.HeadSHA = "moved"
		}
	}
	if err := controller.New(f.options).Poll(t.Context()); err == nil || !strings.Contains(err.Error(), "pull request 7") {
		t.Errorf("error = %v, want one about pull request 7", err)
	}
	if got := f.decisions(t); len(got) != 1 || got[0].number != 9 {
		t.Errorf("decisions = %+v, want one for 9", got)
	}
}

func TestCommentIsEditedInPlace(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	watcher := controller.New(f.options)
	poll := func() {
		t.Helper()
		if err := watcher.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	lookalike := f.gitHub.comments[1]
	poll()
	f.gitHub.checks[0].State = facts.CheckFailed
	f.gitHub.checks[0].CreatorID, f.gitHub.checks[0].Explanation = f.gitHub.pulls[0].Author.ID, "Artifact file update failure"
	poll()
	poll()
	if !slices.Equal(f.gitHub.updates, []int64{101}) {
		t.Errorf("comments %v were updated, want only peephole's own and only once", f.gitHub.updates)
	}
	if f.gitHub.created != 1 || f.gitHub.updated != 1 || !strings.Contains(f.gitHub.comments[101], "check-failed") || !strings.Contains(f.gitHub.comments[101], ": `Artifact file update failure`") {
		t.Errorf("%d created, %d updated: %s", f.gitHub.created, f.gitHub.updated, f.gitHub.comments[101])
	}
	delete(f.gitHub.comments, 101)
	f.gitHub.checks[0].State = facts.CheckPending
	poll()
	if f.gitHub.created != 2 || !strings.Contains(f.gitHub.comments[102], "check-pending") {
		t.Errorf("a deleted comment was not written again: %+v", f.gitHub.comments)
	}
	if f.gitHub.comments[1] != lookalike {
		t.Error("somebody else's comment was changed")
	}
	f.gitHub.failures["update"] = errDown
	f.gitHub.checks[0].State = facts.CheckPassed
	if err := watcher.Poll(t.Context()); !errors.Is(err, errDown) || f.gitHub.created != 2 {
		t.Errorf("error = %v after %d comments, want the failure and no new comment", err, f.gitHub.created)
	}
	delete(f.gitHub.failures, "update")
	poll()
	if strings.Contains(f.gitHub.comments[102], "check-pending") {
		t.Errorf("the failed edit was not repeated: %s", f.gitHub.comments[102])
	}
}

func TestCommentsCanBeSwitchedOff(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.options.Comment = false
	if err := controller.New(f.options).Poll(t.Context()); err != nil || f.gitHub.created != 0 || len(f.decisions(t)) != 1 {
		t.Errorf("%d comments, %v", f.gitHub.created, err)
	}
}

func TestSecondReplicaStaysIdle(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	if _, held, err := f.options.Store.Acquire(t.Context(), "repository:"+repository, "other", time.Hour); err != nil || !held {
		t.Fatal(err)
	}
	if err := controller.New(f.options).Poll(t.Context()); err != nil || f.gitHub.reads != 0 || len(f.decisions(t)) != 0 {
		t.Errorf("a second replica read %d times, %v", f.gitHub.reads, err)
	}
}

func TestLosingTheLeaseStopsTheWork(t *testing.T) {
	t.Parallel()

	for _, moment := range []int{1, 2} {
		f := newFixture(t)
		second := f.gitHub.pulls[0]
		second.Number = 9
		f.gitHub.pulls = append(f.gitHub.pulls, second)
		f.gitHub.afterRead = func(reads int, _ *github.PullRequest) {
			if reads == moment {
				if _, err := f.pool.Exec(t.Context(), `UPDATE leases SET owner = 'other'`); err != nil {
					t.Error(err)
				}
			}
		}
		if err := controller.New(f.options).Poll(t.Context()); err == nil || len(f.decisions(t)) != 0 || f.gitHub.created != 0 || f.gitHub.reads > 2 {
			t.Errorf("error = %v after %d reads and %d comments", err, f.gitHub.reads, f.gitHub.created)
		}
	}
}

func TestClosedDatabaseFailsThePoll(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	if _, err := f.pool.Exec(t.Context(), `DROP TABLE soak_ledger`); err != nil {
		t.Fatal(err)
	}
	if err := controller.New(f.options).Poll(t.Context()); err == nil {
		t.Error("no error without the soak ledger")
	}
	if _, err := f.pool.Exec(t.Context(), `DROP TABLE leases`); err != nil {
		t.Fatal(err)
	}
	if err := controller.New(f.options).Poll(t.Context()); err == nil {
		t.Error("no error without leases")
	}
}

func TestRunStopsAndReleasesItsLeases(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.options.Interval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	f.gitHub.afterRead = func(reads int, _ *github.PullRequest) {
		if reads == 4 {
			cancel()
		}
	}
	controller.New(f.options).Run(ctx)
	var leases int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM leases`).Scan(&leases); err != nil || leases != 0 {
		t.Errorf("%d leases are left, %v", leases, err)
	}
}

func TestRunWaitsForTheRateLimit(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.options.Interval = time.Millisecond
	f.gitHub.failures["read"] = &github.RateLimitError{Until: time.Now().Add(time.Hour)}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	controller.New(f.options).Run(ctx)
	if f.gitHub.reads != 1 {
		t.Errorf("%d reads during the wait, want one", f.gitHub.reads)
	}
}

type offers struct {
	outcomes  []policy.Outcome
	awaiting  []bool
	obstacles []review.Obstacle
	err       error
}

func (o *offers) Offer(_ context.Context, _ store.Lease, decision policy.Decision, _ facts.Snapshot) (policy.Decision, error) {
	o.awaiting = append(o.awaiting, decision.AwaitsReview())
	if len(o.obstacles) > 0 {
		decision = decision.WithObstacles(o.obstacles)
	}
	return decision, o.err
}

func TestDecisionsAreOfferedForReview(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	offered := &offers{}
	f.options.Reviews = offered
	watcher := controller.New(f.options)
	for _, state := range []facts.CheckState{facts.CheckPassed, facts.CheckPending} {
		f.gitHub.checks[0].State = state
		if err := watcher.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(offered.awaiting, []bool{true, false}) {
		t.Errorf("awaiting = %v", offered.awaiting)
	}
	offered.err = errDown
	f.gitHub.checks[0].State = facts.CheckFailed
	if err := watcher.Poll(t.Context()); !errors.Is(err, errDown) || len(f.decisions(t)) != 3 || !strings.Contains(f.gitHub.comments[101], "check-failed") {
		t.Errorf("error = %v; the decision must still be recorded and reported", err)
	}
}

func TestARestoredCommitLosesItsVerdictBeforeItIsDecided(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	database := f.options.Store.(*store.Store)
	f.options.Verdicts = database
	watcher := controller.New(f.options)
	f.soaked(t)
	lease := store.Lease{Name: "repository:" + repository, Owner: f.options.Owner}
	subject := facts.Subject{Repository: repository, Number: 7, HeadSHA: head, BaseBranch: "main"}
	if err := database.AddReview(t.Context(), lease, facts.Snapshot{Subject: subject, Pushes: f.gitHub.pushes}, store.Prepared{}); err != nil {
		t.Fatal(err)
	}
	runner, _, err := database.CreateRunnerToken(t.Context(), "runner")
	if err != nil {
		t.Fatal(err)
	}
	assignment, err := database.Claim(t.Context(), runner.ID, 1, store.ClaimLimits{Lifetime: time.Minute, MaxAttempts: 1, PerRunner: 1})
	if err != nil {
		t.Fatal(err)
	}
	report := review.Report{HeadSHA: head, Recommendation: review.Approve, Model: "test", Risk: review.LowRisk}
	if _, err := database.SubmitVerdict(t.Context(), assignment.VerdictToken, 1, report, store.LiveHead{HeadSHA: head, BaseBranch: "main", Open: true}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := watcher.Poll(t.Context()); err != nil || f.latest(t).outcome != policy.Merge {
		t.Fatalf("decision = %+v, %v, want merge", f.latest(t), err)
	}
	f.gitHub.pushes = append([]facts.Push{{Actor: f.gitHub.pushes[0].Actor, Action: "force_push", After: head, At: f.gitHub.pushes[0].At.Add(time.Hour)}}, f.gitHub.pushes...)
	if err := watcher.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.latest(t); got.outcome != policy.Hold || got.codes != "verdict-missing" {
		t.Errorf("decision = %+v, want the verdict gone after the push", got)
	}
}

func TestAChangeThatCannotBeReviewedIsRecordedForAPerson(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.soaked(t)
	f.options.Reviews = &offers{obstacles: []review.Obstacle{{Kind: review.IncompleteMaterial, Detail: "none are known"}}}
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.latest(t); got.outcome != policy.NeedsPerson || got.codes != "review-impossible verdict-missing" {
		t.Errorf("decision = %+v", got)
	}
	if text := f.gitHub.comments[101]; !strings.Contains(text, "none are known") {
		t.Errorf("comment = %s", text)
	}
}

func TestARenamedFileKeepsItsOldPath(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.soaked(t)
	f.gitHub.comparison.Files = []change.File{{Path: "notes/a.txt", Previous: "deploy/secret/a.txt", Status: "renamed", Patch: "@@ -1 +1 @@\n-a\n+b"}}
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	var files string
	if err := f.pool.QueryRow(t.Context(), `SELECT facts->>'files' FROM decisions ORDER BY id DESC LIMIT 1`).Scan(&files); err != nil || files != `["notes/a.txt", "deploy/secret/a.txt"]` {
		t.Errorf("files %s, %v", files, err)
	}
}
