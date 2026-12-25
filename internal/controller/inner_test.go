package controller_test

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/merger"
	"github.com/sharpintelligence/peephole/internal/merger/mergertest"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	wrapperName = "acme/tools"
	innerName   = "acme/attest"
	programOnly = "runs: {using: node24, main: index.js}\n"
	innerPolicy = `
version: 1
update_bot: {id: 4242, login: "update-bot[bot]"}
required_checks: {acme/shop: [{name: test, app_id: 15368}]}
rules:
  - {name: all, datasources: [github-actions], packages: ["**"], paths: ["**"], kinds: [patch], soak: 7d}
`
)

var (
	innerOld   = strings.Repeat("d", 40)
	innerNew   = strings.Repeat("e", 40)
	innerOther = strings.Repeat("f", 40)
)

// publisher is one repository with actions: its tags, the commits on its
// branch and the files of each commit.
type publisher struct {
	id         int64
	tags       map[string]string
	ownCommits []string
	files      map[string]map[string]string
	prerelease string
	down       bool
}

// innerHosts is GitHub as the home of several actions.
type innerHosts struct {
	repositories map[string]*publisher
	advisory     string
	affected     string
}

func (p *innerHosts) Repository(_ context.Context, name string) (github.Repository, error) {
	found, known := p.repositories[name]
	switch {
	case !known:
		return github.Repository{}, github.ErrNotFound
	case found.down:
		return github.Repository{}, errDown
	}
	return github.Repository{ID: found.id, FullName: name, DefaultBranch: "main", Public: true}, nil
}

func (p *innerHosts) TagCommit(_ context.Context, name, tag string) (string, error) {
	if commit, found := p.repositories[name].tags[tag]; found {
		return commit, nil
	}
	return "", github.ErrNotFound
}

func (p *innerHosts) Tags(_ context.Context, name, prefix string) ([]github.Tag, error) {
	var found []github.Tag
	for tag, commit := range p.repositories[name].tags {
		if strings.HasPrefix(tag, prefix) {
			found = append(found, github.Tag{Name: tag, Object: commit})
		}
	}
	return found, nil
}

func (p *innerHosts) Branches(context.Context, string, string) ([]github.Branch, error) {
	return []github.Branch{{Name: "main", Head: "head"}}, nil
}

func (p *innerHosts) Contains(_ context.Context, name, _, commit string) (bool, error) {
	return slices.Contains(p.repositories[name].ownCommits, commit), nil
}

func (p *innerHosts) Tree(_ context.Context, name, commit string) ([]github.TreeEntry, error) {
	found, known := p.repositories[name]
	if !known || found.files[commit] == nil {
		return nil, github.ErrNotFound
	}
	var entries []github.TreeEntry
	for _, path := range slices.Sorted(maps.Keys(found.files[commit])) {
		entries = append(entries, github.TreeEntry{Path: path, Mode: github.ModeFile, SHA: commit + " " + path})
	}
	return entries, nil
}

func (p *innerHosts) Blob(_ context.Context, name, sha string) ([]byte, error) {
	commit, path, _ := strings.Cut(sha, " ")
	return []byte(p.repositories[name].files[commit][path]), nil
}

func (p *innerHosts) Releases(context.Context, string) ([]github.Release, error) {
	return nil, nil
}

func (p *innerHosts) Release(_ context.Context, name, tag string) (github.Release, error) {
	if p.repositories[name].prerelease == tag {
		return github.Release{Tag: tag, Prerelease: true}, nil
	}
	return github.Release{}, github.ErrNotFound
}

func (p *innerHosts) Advisories(context.Context, string, string) ([]github.GlobalAdvisory, error) {
	entry := github.GlobalAdvisory{ID: "GHSA-1", Severity: "low"}
	entry.Vulnerabilities = slices.Grow(entry.Vulnerabilities, 1)[:1]
	entry.Vulnerabilities[0].Package.Ecosystem, entry.Vulnerabilities[0].Package.Name, entry.Vulnerabilities[0].Range = "actions", p.advisory, p.affected
	return []github.GlobalAdvisory{entry}, nil
}

func wrapping(lines ...string) string {
	return "name: wrapper\nruns:\n  using: composite\n  steps:\n    " + strings.Join(lines, "\n    ") + "\n"
}

func attestAt(commit, version string) string {
	return "- uses: " + innerName + "@" + commit + " # " + version
}

func only(definition string) map[string]string {
	return map[string]string{"action.yml": definition}
}

// newInnerFixture has a workflow that moves a composite action whose only
// difference is the pin of another action inside it.
func newInnerFixture(t *testing.T) (*fixture, *innerHosts) {
	t.Helper()
	f, _ := newActionFixture(t)
	hosts := &innerHosts{advisory: "other/tools", affected: "= 2.0.1", repositories: map[string]*publisher{
		wrapperName: {
			id: 7, tags: map[string]string{"v1.2.3": oldCommit, "v1.2.4": newCommit}, ownCommits: []string{oldCommit, newCommit},
			files: map[string]map[string]string{oldCommit: only(wrapping(attestAt(innerOld, "v2.0.0"))), newCommit: only(wrapping(attestAt(innerNew, "v2.0.1")))},
		},
		innerName: {
			id: 8, tags: map[string]string{"v2.0.0": innerOld, "v2.0.1": innerNew}, ownCommits: []string{innerOld, innerNew},
			files: map[string]map[string]string{innerOld: only(programOnly), innerNew: only(programOnly)},
		},
	}}
	f.rules(t, innerPolicy)
	f.read(hosts)
	return f, hosts
}

func (f *fixture) rules(t *testing.T, text string) {
	t.Helper()
	rules, err := policy.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	f.options.Policy = rules
}

// read looks at the publishers anew, without anything that was read before.
func (f *fixture) read(hosts *innerHosts) {
	definitions := &action.Enricher{GitHub: hosts}
	f.options.Releases = upstream.New(nil, "", time.Now).WithActions(hosts)
	f.options.Inner = definitions
	f.options.Enrichers = []controller.Enricher{definitions, &action.Advisories{Database: hosts, Now: time.Now}}
}

func (f *fixture) poll(t *testing.T) logged {
	t.Helper()
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	return f.latest(t)
}

// stored returns the updates of the snapshot that was recorded last.
func (f *fixture) stored(t *testing.T) []facts.Update {
	t.Helper()
	var encoded []byte
	if err := f.pool.QueryRow(t.Context(), `SELECT snapshot->'updates' FROM heads ORDER BY id DESC LIMIT 1`).Scan(&encoded); err != nil {
		t.Fatal(err)
	}
	var updates []facts.Update
	if err := json.Unmarshal(encoded, &updates); err != nil {
		t.Fatal(err)
	}
	return updates
}

func named(updates []facts.Update) string {
	var names []string
	for _, update := range updates {
		name := update.Package + " " + update.NewVersion
		if update.Inside != nil {
			name += " inside " + update.Inside.Action
		}
		names = append(names, name)
	}
	return strings.Join(names, ", ")
}

// details returns the reasons of the latest decision that have a code.
func (f *fixture) details(t *testing.T, code policy.Code) []string {
	t.Helper()
	rows, err := f.pool.Query(t.Context(), `SELECT reason->>'detail' FROM jsonb_array_elements((SELECT reasons FROM decisions ORDER BY id DESC LIMIT 1)) reason WHERE reason->>'code' = $1`, string(code))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var found []string
	for rows.Next() {
		var detail string
		if err := rows.Scan(&detail); err != nil {
			t.Fatal(err)
		}
		found = append(found, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return found
}

func TestAnActionThatOnlyMovesAnInnerPinIsApprovedByTheCode(t *testing.T) {
	t.Parallel()

	f, _ := newInnerFixture(t)
	f.soaked(t)
	if got := f.latest(t); got.codeOutcome != policy.Hold || got.codes != "soaking verdict-missing" {
		t.Fatalf("first look: %+v", got)
	}
	if soaking := f.details(t, policy.Soaking); len(soaking) != 2 || !strings.HasPrefix(soaking[0], "acme/attest v2.0.1 inside acme/tools until ") {
		t.Errorf("soaking = %q", soaking)
	}
	if got := f.poll(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
		t.Fatalf("after the soak: %+v", got)
	}
	updates := f.stored(t)
	if named(updates) != "acme/tools v1.2.4, acme/attest v2.0.1 inside acme/tools" {
		t.Fatalf("updates = %s", named(updates))
	}
	inner := updates[1]
	if inside := *inner.Inside; inside.Action != wrapperName || inside.Commit != newCommit || inside.Step != 0 || inside.Line != 5 || len(inside.Inputs) != 0 || len(inner.Uses) != 0 || !slices.Equal(inner.Files, []string{workflowPath}) ||
		inner.OldDigest != innerOld || inner.NewDigest != innerNew || inner.Action == nil || inner.Action.Branch != "main" || inner.Release.RepositoryID != 8 {
		t.Errorf("inner update = %+v", inner)
	}
	for _, want := range []string{"- `acme/attest` inside `acme/tools` `v2.0.0` to `v2.0.1` (github-actions, patch, ", "- `acme/attest` inside `acme/tools`, commit `" + innerNew + "` on branch `main`"} {
		if text := f.gitHub.comments[101]; !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
}

// failingInner cannot read what is inside an action.
type failingInner struct{}

func (failingInner) Inner(context.Context, facts.Update) ([]facts.Update, error) {
	return nil, errDown
}

// TestInnerPinsThatTheCodeRefuses changes one thing about a change that would
// be approved. Every check that looks at an action looks at the inner one too.
func TestInnerPinsThatTheCodeRefuses(t *testing.T) {
	t.Parallel()

	inner := func(change func(*publisher)) func(*testing.T, *fixture, *innerHosts) {
		return func(_ *testing.T, _ *fixture, hosts *innerHosts) { change(hosts.repositories[innerName]) }
	}
	outerAfter := func(definition string) func(*testing.T, *fixture, *innerHosts) {
		return func(_ *testing.T, _ *fixture, hosts *innerHosts) {
			hosts.repositories[wrapperName].files[newCommit] = only(definition)
		}
	}
	const moved = `acme/tools v1.2.4: runs/steps/0/uses: "acme/attest@dddddddddddddddddddddddddddddddddddddddd" -> "acme/attest@eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"`
	for name, test := range map[string]struct {
		change  func(*testing.T, *fixture, *innerHosts)
		codes   string
		differs string
	}{
		"its commit exists only in a fork":    {inner(func(p *publisher) { p.ownCommits = []string{innerOld} }), "commit-not-on-branch verdict-missing", ""},
		"its tag points to another commit":    {inner(func(p *publisher) { p.tags["v2.0.1"] = innerOther }), "content-mismatch soaking tag-moved verdict-missing", ""},
		"its repository has an old name":      {inner(func(p *publisher) { p.id = 9 }), "repository-replaced verdict-missing", ""},
		"its tag is gone":                     {inner(func(p *publisher) { delete(p.tags, "v2.0.1") }), "release-missing soaking verdict-missing", ""},
		"its old comment lies":                {inner(func(p *publisher) { p.tags["v2.0.0"] = innerOther }), "old-version-wrong verdict-missing", ""},
		"its release is marked a pre-release": {inner(func(p *publisher) { p.prerelease = "v2.0.1" }), "release-withdrawn verdict-missing", ""},
		"it has a new advisory":               {func(_ *testing.T, _ *fixture, hosts *innerHosts) { hosts.advisory = innerName }, "advisory-introduced verdict-missing", ""},
		"no rule names its publisher": {func(t *testing.T, f *fixture, _ *innerHosts) {
			t.Helper()
			f.rules(t, strings.Replace(innerPolicy, `packages: ["**"]`, `packages: ["acme/tools"]`, 1))
		}, "not-allowed verdict-missing", ""},
		"nobody may approve it": {func(t *testing.T, f *fixture, _ *innerHosts) {
			t.Helper()
			f.rules(t, innerPolicy+"never_approve_packages: [acme/attest]\n")
		}, "never-approve-package verdict-missing", ""},
		"GitHub does not answer about it": {inner(func(p *publisher) { p.down = true }), "evidence-missing incomplete-data registry-unreachable soaking verdict-missing", ""},
		"its own definition differs": {
			inner(func(p *publisher) { p.files[innerNew] = only("inputs: {extra: {description: d}}\n" + programOnly) }), "action-differs verdict-missing", "acme/attest v2.0.1 inside acme/tools: inputs/extra is new",
		},
		"it moves a pin of its own": {inner(func(p *publisher) {
			p.files[innerOld], p.files[innerNew] = only(wrapping("- uses: acme/deep@"+oldCommit+" # v3.0.0")), only(wrapping("- uses: acme/deep@"+newCommit+" # v3.0.1"))
		}), "action-differs verdict-missing", `acme/attest v2.0.1 inside acme/tools: runs/steps/0/uses: "acme/deep@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" -> "acme/deep@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"`},

		"the pin has no version comment": {outerAfter(wrapping("- uses: " + innerName + "@" + innerNew)), "action-differs verdict-missing", moved},
		"the pin is a tag":               {outerAfter(wrapping("- uses: " + innerName + "@v2.0.1 # v2.0.1")), "action-differs verdict-missing", `acme/tools v1.2.4: runs/steps/0/uses: "acme/attest@dddddddddddddddddddddddddddddddddddddddd" -> "acme/attest@v2.0.1"`},
		"something else differs as well": {outerAfter(wrapping(attestAt(innerNew, "v2.0.1"), "  with: {push: true}")), "action-differs verdict-missing", `acme/tools v1.2.4: runs/steps/0/with/push: (absent) -> "true"`},
		"what is inside cannot be read":  {func(_ *testing.T, f *fixture, _ *innerHosts) { f.options.Inner = failingInner{} }, "action-differs incomplete-data verdict-missing", moved},
		"nobody reads what is inside":    {func(_ *testing.T, f *fixture, _ *innerHosts) { f.options.Inner = nil }, "action-differs verdict-missing", moved},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, hosts := newInnerFixture(t)
			f.soaked(t)
			f.read(hosts)
			test.change(t, f, hosts)
			if got := f.poll(t); got.codes != test.codes || got.codeOutcome == policy.Merge {
				t.Fatalf("got %+v, want %s", got, test.codes)
			}
			if got := strings.Join(f.details(t, policy.ActionDiffers), "\n"); got != test.differs {
				t.Errorf("differs\n%s\nwant\n%s", got, test.differs)
			}
		})
	}
}

// TestANewerReleaseOfAnInnerActionDoesNotHold is the counterpart of
// TestANewerReleaseOfAnActionHolds: the bot cannot move a pin inside an action.
func TestANewerReleaseOfAnInnerActionDoesNotHold(t *testing.T) {
	t.Parallel()

	f, hosts := newInnerFixture(t)
	f.options.Verdicts = verdicts{recommendation: review.Approve}
	hosts.repositories[innerName].tags["v2.0.2"] = innerOther
	f.soaked(t)
	f.read(hosts)
	if got := f.poll(t); got.outcome != policy.Merge || got.codes != "" {
		t.Fatalf("decision = %+v", got)
	}
	if inner := f.stored(t)[1]; len(inner.Release.Newer) != 1 || inner.Release.Newer[0].Version != "v2.0.2" {
		t.Errorf("newer = %+v", inner.Release.Newer)
	}
	if text := f.gitHub.comments[101]; strings.Contains(text, "v2.0.2") {
		t.Errorf("comment = %s", text)
	}
	hosts.repositories[wrapperName].tags["v1.2.5"] = otherCommit
	f.read(hosts)
	if _, err := f.pool.Exec(t.Context(), `UPDATE listed_lines SET listed_at = listed_at - interval '30 days'`); err != nil {
		t.Fatal(err)
	}
	if got, held := f.poll(t), f.details(t, policy.NewerRelease); got.outcome != policy.Hold || len(held) != 1 || !strings.HasPrefix(held[0], "acme/tools v1.2.4: the registry also lists v1.2.5,") {
		t.Errorf("a newer release of the action around it: %+v, %q", got, held)
	}
}

func twoSteps(first, second string) string {
	return "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: " + first + "\n      - uses: " + second + "\n"
}

// TestAnInnerPinThatTheWorkflowMovesTooIsOneUpdate has the inner action in a
// step of the workflow as well. It stays an update of the workflow, with
// everything that holds for one.
func TestAnInnerPinThatTheWorkflowMovesTooIsOneUpdate(t *testing.T) {
	t.Parallel()

	f, hosts := newInnerFixture(t)
	f.options.Verdicts = verdicts{recommendation: review.Approve}
	f.gitHub.pulls[0].Title = "Update actions"
	f.gitHub.contents = map[string]string{
		"fork " + workflowPath:    twoSteps(wrapperName+"@"+oldCommit+" # v1.2.3", innerName+"@"+innerOld+" # v2.0.0"),
		head + " " + workflowPath: twoSteps(wrapperName+"@"+newCommit+" # v1.2.4", innerName+"@"+innerNew+" # v2.0.1"),
	}
	hosts.repositories[innerName].tags["v2.0.2"] = innerOther
	f.soaked(t)
	f.read(hosts)
	if got := f.poll(t); got.outcome != policy.Hold || got.codes != string(policy.NewerRelease) {
		t.Fatalf("decision = %+v", got)
	}
	updates := f.stored(t)
	if named(updates) != "acme/attest v2.0.1, acme/tools v1.2.4" || len(updates[0].Uses) != 1 || len(updates[1].Action.Differs) != 0 {
		t.Errorf("updates = %s: %+v", named(updates), updates)
	}
}

// TestTwoActionsThatMoveTheSameInnerPin has two actions of one repository.
// The pin is checked once, and neither action differs.
func TestTwoActionsThatMoveTheSameInnerPin(t *testing.T) {
	t.Parallel()

	f, hosts := newInnerFixture(t)
	f.gitHub.pulls[0].Title = "Update actions"
	f.gitHub.contents = map[string]string{
		"fork " + workflowPath:    twoSteps(wrapperName+"@"+oldCommit+" # v1.2.3", wrapperName+"/sub@"+oldCommit+" # v1.2.3"),
		head + " " + workflowPath: twoSteps(wrapperName+"@"+newCommit+" # v1.2.4", wrapperName+"/sub@"+newCommit+" # v1.2.4"),
	}
	files := hosts.repositories[wrapperName].files
	files[oldCommit]["sub/action.yml"], files[newCommit]["sub/action.yml"] = wrapping("- run: make", "  shell: bash", attestAt(innerOld, "v2.0.0")), wrapping("- run: make", "  shell: bash", attestAt(innerNew, "v2.0.1"))
	f.soaked(t)
	f.read(hosts)
	if got := f.poll(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
		t.Fatalf("decision = %+v, differs %q", got, f.details(t, policy.ActionDiffers))
	}
	if updates := f.stored(t); named(updates) != "acme/tools v1.2.4, acme/tools/sub v1.2.4, acme/attest v2.0.1 inside acme/tools" {
		t.Errorf("updates = %s", named(updates))
	}
}

const releasePath = ".github/workflows/release.yml"

func oneStep(uses string) string {
	return "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: " + uses + "\n"
}

// TestAnInnerPinBehindTwoWorkflowsIsJudgedForBoth has one workflow that uses
// the action around the pin, and another that reaches the same pin through a
// second action or names it in a step. It is one update, and it runs in both.
func TestAnInnerPinBehindTwoWorkflowsIsJudgedForBoth(t *testing.T) {
	t.Parallel()

	const both = workflowPath + ", " + releasePath
	sub, step := wrapperName+"/sub", innerName
	for name, test := range map[string]struct {
		other    [2]string
		paths    string
		newInput bool
		codes    string
		detail   string
	}{
		"two actions, a rule for every workflow": {[2]string{sub + "@" + oldCommit + " # v1.2.3", sub + "@" + newCommit + " # v1.2.4"}, "**", false, "verdict-missing", ""},
		"two actions, a rule for the workflow of the first": {
			[2]string{sub + "@" + oldCommit + " # v1.2.3", sub + "@" + newCommit + " # v1.2.4"},
			releasePath, false,
			"not-allowed verdict-missing", "no rule allows acme/attest v2.0.1 inside acme/tools in " + releasePath + ", " + workflowPath,
		},
		"a step and an action, a rule for every workflow": {[2]string{step + "@" + innerOld + " # v2.0.0", step + "@" + innerNew + " # v2.0.1"}, "**", false, "verdict-missing", ""},
		"a step and an action, a rule for the workflow of the step": {
			[2]string{step + "@" + innerOld + " # v2.0.0", step + "@" + innerNew + " # v2.0.1"},
			workflowPath, false,
			"not-allowed verdict-missing", "no rule allows acme/attest v2.0.1 in " + both,
		},
		"a step and an action, and a new input": {
			[2]string{step + "@" + innerOld + " # v2.0.0", step + "@" + innerNew + " # v2.0.1"},
			"**", true,
			"action-differs verdict-missing", "acme/attest v2.0.1: inputs/extra is new",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, hosts := newInnerFixture(t)
			f.rules(t, strings.Replace(innerPolicy, `packages: ["**"], paths: ["**"]`, `packages: ["acme/tools", "acme/tools/sub"], paths: ["**"]`, 1)+
				`  - {name: inner, datasources: [github-actions], packages: ["acme/attest"], paths: ["`+test.paths+`"], kinds: [patch], soak: 7d}`+"\n")
			f.gitHub.pulls[0].Title, f.gitHub.pulls[0].ChangedFiles = "Update actions", 2
			f.gitHub.comparison.Files = append(f.gitHub.comparison.Files, f.gitHub.comparison.Files[0])
			f.gitHub.comparison.Files[1].Path, f.gitHub.comparison.Files[1].SHA = releasePath, head+" "+releasePath
			f.gitHub.contents = map[string]string{
				"fork " + workflowPath: oneStep(test.other[0]), head + " " + workflowPath: oneStep(test.other[1]),
				"fork " + releasePath: oneStep(wrapperName + "@" + oldCommit + " # v1.2.3"), head + " " + releasePath: oneStep(wrapperName + "@" + newCommit + " # v1.2.4"),
			}
			files := hosts.repositories[wrapperName].files
			files[oldCommit]["sub/action.yml"], files[newCommit]["sub/action.yml"] = wrapping(attestAt(innerOld, "v2.0.0")), wrapping(attestAt(innerNew, "v2.0.1"))
			if test.newInput {
				hosts.repositories[innerName].files[innerNew] = only("inputs: {extra: {description: d}}\n" + programOnly)
			}
			f.soaked(t)
			f.read(hosts)
			got := f.poll(t)
			if got.codes != test.codes || (got.codeOutcome == policy.Merge) != (test.detail == "") {
				t.Fatalf("decision = %+v, updates %s", got, named(f.stored(t)))
			}
			if detail := strings.Join(append(f.details(t, policy.NotAllowed), f.details(t, policy.ActionDiffers)...), "\n"); detail != test.detail {
				t.Errorf("detail\n%s\nwant\n%s", detail, test.detail)
			}
		})
	}
}

// loggedUpdates notes which updates the merge log is asked about and given.
type loggedUpdates struct {
	*store.Store
	asked      []string
	authorised []string
}

func (l *loggedUpdates) MergedBefore(ctx context.Context, subject facts.Subject, update facts.Update) (int, bool, error) {
	l.asked = append(l.asked, update.Package)
	return l.Store.MergedBefore(ctx, subject, update)
}

func (l *loggedUpdates) AuthoriseMerge(ctx context.Context, lease store.Lease, decision int64, base string, request merger.Request, updates []facts.Update, notMerged int64) (store.MergeAttempt, error) {
	l.authorised = append(l.authorised, named(updates))
	return l.Store.AuthoriseMerge(ctx, lease, decision, base, request, updates, notMerged)
}

// TestAnInnerPinIsNotInTheMergeLog merges an action with a pin inside. Another
// action can bring the same pin later, and nobody took anything back then.
func TestAnInnerPinIsNotInTheMergeLog(t *testing.T) {
	t.Parallel()

	f, hosts := newInnerFixture(t)
	m := &merging{fixture: f, doorstep: mergertest.New(t), commits: commits{}, base: mainCommit}
	m.gitHub.pulls[0].URL = "https://github.example/acme/shop/pull/7"
	m.options.Verdicts, m.options.Reviews = m.database, searching{&m.base}
	m.soaked(t)
	m.approve(t, 7)
	m.read(hosts)
	m.options.Enrichers = append(m.options.Enrichers, reversible{facts.Reversible})
	log := &loggedUpdates{Store: m.database}
	m.options.Merging = &controller.Merging{Merger: merger.NewClient(m.doorstep.URL, mergertest.TokenFile(t)), Log: log, Commits: m.commits, Repositories: []string{repository}}
	m.doorstep.Open(pullSeven, mergertest.Pull{Head: head, Base: mainCommit})
	m.mustPoll(t)
	if got := m.latest(t); got.outcome != policy.Merge || m.requests(t) != "merged:merged" {
		t.Fatalf("decision %+v, requests %s", got, m.requests(t))
	}
	if !slices.Equal(slices.Compact(log.asked), []string{wrapperName}) || !slices.Equal(log.authorised, []string{"acme/tools v1.2.4"}) {
		t.Errorf("asked about %q, logged %q", log.asked, log.authorised)
	}
	inner := m.stored(t)[1]
	if inner.Inside == nil {
		t.Fatalf("updates = %s", named(m.stored(t)))
	}
	for _, update := range []facts.Update{inner, m.stored(t)[0]} {
		number, _, err := m.database.MergedBefore(t.Context(), facts.Subject{Repository: repository, Number: 12}, update)
		if merged := number != 0; err != nil || merged != (update.Inside == nil) {
			t.Errorf("%s was merged before with #%d, %v", update.Package, number, err)
		}
	}
}
