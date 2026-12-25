package controller_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const workflowPath = ".github/workflows/ci.yml"

var (
	oldCommit   = strings.Repeat("a", 40)
	newCommit   = strings.Repeat("b", 40)
	otherCommit = strings.Repeat("c", 40)
)

// actionHost is GitHub as the publisher of one action. A commit without a
// definition of its own has one that takes no input.
type actionHost struct {
	tags        map[string]string
	definitions map[string]string
	ownCommits  []string
	releases    []github.Release
	advisories  string
	id          int64
	calls       int
}

func (h *actionHost) Repository(_ context.Context, name string) (github.Repository, error) {
	h.calls++
	if name != "acme/tools" {
		return github.Repository{}, github.ErrNotFound
	}
	return github.Repository{ID: h.id, FullName: "acme/tools", DefaultBranch: "main", Public: true}, nil
}

func (h *actionHost) TagCommit(_ context.Context, _, tag string) (string, error) {
	if commit, found := h.tags[tag]; found {
		return commit, nil
	}
	return "", github.ErrNotFound
}

func (h *actionHost) Tags(_ context.Context, _, prefix string) ([]github.Tag, error) {
	var found []github.Tag
	for name, commit := range h.tags {
		if strings.HasPrefix(name, prefix) {
			found = append(found, github.Tag{Name: name, Object: commit})
		}
	}
	return found, nil
}

func (h *actionHost) Branches(context.Context, string, string) ([]github.Branch, error) {
	return []github.Branch{{Name: "main", Head: "head"}}, nil
}

func (h *actionHost) Contains(_ context.Context, _, _, commit string) (bool, error) {
	return slices.Contains(h.ownCommits, commit), nil
}

func (h *actionHost) Tree(_ context.Context, _, commit string) ([]github.TreeEntry, error) {
	return []github.TreeEntry{{Path: "action.yml", Mode: github.ModeFile, SHA: commit}}, nil
}

func (h *actionHost) Blob(_ context.Context, _, commit string) ([]byte, error) {
	return []byte(h.definitions[commit] + "runs: {using: node24, main: index.js}\n"), nil
}

func (h *actionHost) Releases(context.Context, string) ([]github.Release, error) {
	return h.releases, nil
}

func (h *actionHost) Release(context.Context, string, string) (github.Release, error) {
	return github.Release{}, github.ErrNotFound
}

func (h *actionHost) Advisories(_ context.Context, _, kind string) ([]github.GlobalAdvisory, error) {
	entry := github.GlobalAdvisory{ID: "GHSA-1", Severity: "low"}
	entry.Vulnerabilities = slices.Grow(entry.Vulnerabilities, 1)[:1]
	entry.Vulnerabilities[0].Package.Ecosystem, entry.Vulnerabilities[0].Package.Name, entry.Vulnerabilities[0].Range = "actions", h.advisories, "= 1.2.4"
	return []github.GlobalAdvisory{entry}, nil
}

func pinned(commit, version string) string {
	return "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: acme/tools@" + commit + " # " + version + "\n"
}

func newActionFixture(t *testing.T) (*fixture, *actionHost) {
	t.Helper()
	f := newFixture(t)
	rules, err := policy.Parse([]byte(strings.Replace(policyText, "[docker]", "[docker, github-actions]", 1)))
	if err != nil {
		t.Fatal(err)
	}
	host := &actionHost{id: 7, tags: map[string]string{"v1.2.3": oldCommit, "v1.2.4": newCommit}, ownCommits: []string{oldCommit, newCommit}, advisories: "other/tools"}
	f.gitHub.pulls[0].Title = "Bump acme/tools from 1.2.3 to 1.2.4"
	f.gitHub.comparison.Files[0].Path, f.gitHub.comparison.Files[0].SHA = workflowPath, head+" "+workflowPath
	f.gitHub.contents = map[string]string{"fork " + workflowPath: pinned(oldCommit, "v1.2.3"), head + " " + workflowPath: pinned(newCommit, "v1.2.4")}
	f.options.Policy = rules
	f.options.Releases = upstream.New(nil, "", time.Now).WithActions(host)
	f.options.Enrichers = []controller.Enricher{&action.Enricher{GitHub: host}, &action.Advisories{Database: host, Now: time.Now}}
	return f, host
}

func TestActionUpdateIsApprovedByTheCode(t *testing.T) {
	t.Parallel()

	f, _ := newActionFixture(t)
	f.soaked(t)
	if got := f.latest(t); got.codeOutcome != policy.Hold || got.codes != "soaking verdict-missing" {
		t.Fatalf("first look: %+v", got)
	}
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.latest(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
		t.Errorf("after the soak: %+v", got)
	}
	if text := f.gitHub.comments[101]; !strings.Contains(text, "commit `"+newCommit+"` on branch `main`") {
		t.Errorf("comment = %s", text)
	}
}

// TestADefaultThatTakesNoMoreNeedsNobody has an action whose new version
// narrows the default that was the token and adds two inputs for it.
func TestADefaultThatTakesNoMoreNeedsNobody(t *testing.T) {
	t.Parallel()

	const (
		before = "inputs:\n  token: {default: '${{ github.token }}', description: a}\n  version: {required: false}\n"
		after  = "inputs:\n  token: {default: \"${{ github.server_url == 'https://github.com' && github.token || '' }}\", description: b}\n  version: {required: false}\n" +
			"  server_token: {default: \"${{ github.server_url != 'https://github.com' && github.token || '' }}\", required: false}\n  job_token: {default: '${{ github.token }}'}\n"
	)
	for name, test := range map[string]struct {
		input string
		codes string
		told  []string
	}{
		"the workflow leaves the token to the action": {"version", "verdict-missing", []string{
			"2 new inputs default to what another input was handed before, or to nothing: `job_token`, `server_token`", "1 inputs default to what they did before, or to nothing: `token`",
		}},
		"the workflow sets the token": {"token", "action-differs verdict-missing", []string{"v1.2.4: inputs/job_token is new`", "v1.2.4: inputs/server_token is new`", "v1.2.4: inputs/token/default: "}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, host := newActionFixture(t)
			host.definitions = map[string]string{oldCommit: before, newCommit: after}
			for key, text := range f.gitHub.contents {
				f.gitHub.contents[key] = text + "        with:\n          " + test.input + ": 1\n"
			}
			f.soaked(t)
			if err := controller.New(f.options).Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			got := f.latest(t)
			if got.codes != test.codes || (got.codeOutcome == policy.Merge) != (test.codes == "verdict-missing") {
				t.Errorf("got %+v, want %s", got, test.codes)
			}
			for _, want := range test.told {
				if text := f.gitHub.comments[101]; !strings.Contains(text, want) {
					t.Errorf("%q is missing in\n%s", want, text)
				}
			}
		})
	}
}

func TestActionUpdatesThatTheCodeRefuses(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(*testing.T, *fixture, *actionHost)
		codes  string
	}{
		"commit that exists only in a fork": {func(_ *testing.T, _ *fixture, h *actionHost) { h.ownCommits = []string{oldCommit} }, "commit-not-on-branch verdict-missing"},
		"tag moved after it was seen":       {func(_ *testing.T, _ *fixture, h *actionHost) { h.tags["v1.2.4"] = otherCommit }, "content-mismatch soaking tag-moved verdict-missing"},
		"tag moved, and the bot followed": {func(t *testing.T, f *fixture, h *actionHost) {
			t.Helper()
			h.tags["v1.2.4"], h.ownCommits = otherCommit, append(h.ownCommits, otherCommit)
			f.gitHub.contents[head+" "+workflowPath] = pinned(otherCommit, "v1.2.4")
			f.options.Releases = upstream.New(nil, "", time.Now).WithActions(h)
			f.soaked(t)
		}, "tag-moved verdict-missing"},
		"repository of an old name":  {func(_ *testing.T, _ *fixture, h *actionHost) { h.id = 8 }, "repository-replaced verdict-missing"},
		"tag is gone":                {func(_ *testing.T, _ *fixture, h *actionHost) { delete(h.tags, "v1.2.4") }, "release-missing soaking verdict-missing"},
		"the old comment lies":       {func(_ *testing.T, _ *fixture, h *actionHost) { h.tags["v1.2.3"] = otherCommit }, "old-version-wrong verdict-missing"},
		"new advisory of low weight": {func(_ *testing.T, _ *fixture, h *actionHost) { h.advisories = "acme/tools" }, "advisory-introduced verdict-missing"},
		"a link": {func(_ *testing.T, f *fixture, _ *actionHost) {
			f.gitHub.modes = map[string]string{"fork " + workflowPath: "120000", head + " " + workflowPath: "120000"}
		}, "no-update unexpected-change verdict-missing workflow-change"},
		"a changed mode": {func(_ *testing.T, f *fixture, _ *actionHost) {
			f.gitHub.modes = map[string]string{head + " " + workflowPath: github.ModeExecutable}
		}, "no-update unexpected-change verdict-missing workflow-change"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, host := newActionFixture(t)
			f.soaked(t)
			test.change(t, f, host)
			f.options.Releases = upstream.New(nil, "", time.Now).WithActions(host)
			f.options.Enrichers = []controller.Enricher{&action.Enricher{GitHub: host}, &action.Advisories{Database: host, Now: time.Now}}
			if err := controller.New(f.options).Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := f.latest(t); got.codes != test.codes || got.codeOutcome == policy.Merge {
				t.Errorf("got %+v, want %s", got, test.codes)
			}
		})
	}
}

func TestNobodyIsAskedAboutActionsUntilARuleNamesThem(t *testing.T) {
	t.Parallel()

	f, host := newActionFixture(t)
	rules, err := policy.Parse([]byte(policyText))
	if err != nil {
		t.Fatal(err)
	}
	f.options.Policy = rules
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.latest(t); got.codeOutcome != policy.NeedsPerson || !strings.Contains(got.codes, "workflow-change") || host.calls != 0 {
		t.Errorf("got %+v after %d calls", got, host.calls)
	}
}
