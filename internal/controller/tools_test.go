package controller_test

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	toolRepository = "acme/tool"
	toolInputs     = "tool_inputs:\n  - {action: acme/tools, input: tool-version, repository: acme/tool}\n"
	toolSaid       = "acme/tool v1.2.4, passed to acme/tools as tool-version"
)

// toolHost is GitHub as the publisher of one tool, and of the action that installs it.
type toolHost struct {
	*actionHost
	commits  map[string]string
	releases []github.Release
	entries  []github.RepositoryAdvisory
	global   map[string][]github.GlobalAdvisory
	refused  error
	silent   error
	noCommit error
	away     bool
	toolID   int64
	asked    int
}

func (h *toolHost) Repository(ctx context.Context, name string) (github.Repository, error) {
	if name != toolRepository {
		return h.actionHost.Repository(ctx, name)
	}
	h.asked++
	if h.away {
		return github.Repository{}, github.ErrNotFound
	}
	return github.Repository{ID: h.toolID, FullName: toolRepository, DefaultBranch: "main", Public: true}, nil
}

func (h *toolHost) TagCommit(ctx context.Context, repository, tag string) (string, error) {
	if repository != toolRepository {
		return h.actionHost.TagCommit(ctx, repository, tag)
	}
	if h.noCommit != nil {
		return "", h.noCommit
	}
	if commit, found := h.commits[tag]; found {
		return commit, nil
	}
	return "", github.ErrNotFound
}

func (h *toolHost) Tags(ctx context.Context, repository, prefix string) ([]github.Tag, error) {
	if repository != toolRepository {
		return h.actionHost.Tags(ctx, repository, prefix)
	}
	var found []github.Tag
	for name, commit := range h.commits {
		if strings.HasPrefix(name, prefix) {
			found = append(found, github.Tag{Name: name, Object: commit})
		}
	}
	return found, nil
}

func (h *toolHost) Releases(ctx context.Context, repository string) ([]github.Release, error) {
	if repository != toolRepository {
		return h.actionHost.Releases(ctx, repository)
	}
	return h.releases, nil
}

func (h *toolHost) Release(ctx context.Context, repository, tag string) (github.Release, error) {
	if repository != toolRepository {
		return h.actionHost.Release(ctx, repository, tag)
	}
	for _, release := range h.releases {
		if release.Tag == tag {
			return release, nil
		}
	}
	return github.Release{}, github.ErrNotFound
}

func (h *toolHost) RepositoryAdvisories(context.Context, string) ([]github.RepositoryAdvisory, error) {
	return h.entries, h.refused
}

func (h *toolHost) AdvisoriesAbout(_ context.Context, ecosystem, kind, name string) ([]github.GlobalAdvisory, error) {
	return h.global[ecosystem+" "+kind+" "+name], h.silent
}

func installing(commit, comment, value string) string {
	return pinned(commit, comment) + "        with:\n          tool-version: " + value + "\n"
}

func (f *fixture) ask(host *toolHost) {
	definitions := &action.Enricher{GitHub: host}
	f.options.Releases = upstream.New(nil, "", time.Now).WithActions(host)
	f.options.Enrichers = []controller.Enricher{definitions, &action.Advisories{Database: host, Now: time.Now}, &action.ToolAdvisories{GitHub: host, Now: time.Now}}
}

func newToolFixture(t *testing.T) (*fixture, *toolHost) {
	t.Helper()
	f := newFixture(t)
	f.rules(t, strings.Replace(policyText, "[docker]", "[docker, github-releases]", 1)+toolInputs)
	published := time.Now().Add(-30 * 24 * time.Hour)
	host := &toolHost{
		actionHost: &actionHost{id: 7, tags: map[string]string{"v1.2.3": oldCommit, "v1.2.4": newCommit}, ownCommits: []string{oldCommit, newCommit}, advisories: "other/tools"},
		commits:    map[string]string{"v1.2.3": "one", "v1.2.4": "two"},
		releases:   []github.Release{{Tag: "v1.2.4", PublishedAt: &published, Assets: []github.Asset{{Name: "tool.tar.gz", Size: 10, Digest: "sha256:aa"}}}},
		entries:    []github.RepositoryAdvisory{}, toolID: 9,
	}
	f.gitHub.pulls[0].Title = "Update dependency acme/tool to v1.2.4"
	f.gitHub.comparison.Files[0].Path, f.gitHub.comparison.Files[0].SHA = workflowPath, head+" "+workflowPath
	f.gitHub.contents = map[string]string{"fork " + workflowPath: installing(oldCommit, "v1.2.3", "v1.2.3"), head + " " + workflowPath: installing(oldCommit, "v1.2.3", "v1.2.4")}
	f.ask(host)
	return f, host
}

// TestAToolVersionSoaksFromItsFirstSighting reads a release that is a month
// old. Nobody saw what it was made of then, so its soak starts now.
func TestAToolVersionSoaksFromItsFirstSighting(t *testing.T) {
	t.Parallel()

	f, host := newToolFixture(t)
	if got := f.poll(t); got.codeOutcome != policy.Hold || got.codes != "soaking verdict-missing" {
		t.Fatalf("first look: %+v", got)
	}
	updates := f.stored(t)
	if len(updates) != 1 || updates[0].Datasource != facts.GitHubReleases || updates[0].Package != toolRepository || updates[0].NewDigest != "" ||
		updates[0].Tool == nil || !reflect.DeepEqual(*updates[0].Tool, facts.ToolInput{Action: "acme/tools", Input: "tool-version", ReleaseTag: "v{version}"}) ||
		len(updates[0].Uses) != 1 || updates[0].Uses[0].Place() != workflowPath+":8" {
		t.Fatalf("updates = %+v", updates)
	}
	release := updates[0].Release
	if release.Content != facts.ContentMatches || release.FirstSeenAt.IsZero() || release.OtherContent || !release.PinnedAt.IsZero() || release.RepositoryID != 9 ||
		release.Source != "https://github.com/acme/tool/releases/tag/v1.2.4" || !strings.HasPrefix(release.ServedDigest, "sha256:") {
		t.Errorf("release = %+v", release)
	}
	f.soaked(t)
	f.ask(host)
	if got := f.poll(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
		t.Errorf("after the soak: %+v", got)
	}
}

func TestToolVersionsThatTheCodeRefuses(t *testing.T) {
	t.Parallel()

	yesterday := time.Now().Add(-24 * time.Hour)
	for name, test := range map[string]struct {
		change func(*fixture, *toolHost)
		codes  string
		detail map[policy.Code]string
	}{
		"published after it was first seen": {func(_ *fixture, h *toolHost) { h.releases[0].PublishedAt = &yesterday }, "soaking verdict-missing", nil},
		"a file of the release was replaced": {func(_ *fixture, h *toolHost) { h.releases[0].Assets[0].Digest = "sha256:bb" }, "soaking tag-moved verdict-missing", map[policy.Code]string{
			policy.TagMoved: toolSaid + ": peephole saw this release with another commit or other files before, so it was changed after it was published",
		}},
		"a file was added to the release": {func(_ *fixture, h *toolHost) {
			h.releases[0].Assets = append(h.releases[0].Assets, github.Asset{Name: "tool.sig", Size: 1, Digest: "sha256:cc"})
		}, "soaking tag-moved verdict-missing", nil},
		"the tag points to another commit": {func(_ *fixture, h *toolHost) { h.commits["v1.2.4"] = "three" }, "soaking tag-moved verdict-missing", nil},
		"the release is gone":              {func(_ *fixture, h *toolHost) { h.releases = nil }, "release-missing soaking verdict-missing", nil},
		"the release is a pre-release now": {func(_ *fixture, h *toolHost) { h.releases[0].Prerelease = true }, "release-withdrawn verdict-missing", nil},
		"followed by the next release within days": {func(_ *fixture, h *toolHost) {
			h.commits["v1.2.5"], h.releases = "four", append(h.releases, github.Release{Tag: "v1.2.5", PublishedAt: h.releases[0].PublishedAt})
		}, "quickly-replaced verdict-missing", nil},
		"the repository has another number": {func(_ *fixture, h *toolHost) { h.toolID = 10 }, "repository-replaced verdict-missing", nil},
		"a new advisory of low weight": {func(_ *fixture, h *toolHost) {
			h.entries = []github.RepositoryAdvisory{published("GHSA-1", "low", ">= 1.2.4")}
		}, "advisory-introduced verdict-missing", map[policy.Code]string{policy.AdvisoryIntroduced: toolSaid + ": new is GHSA-1 (low) in acme/tool"}},
		"an advisory with a range nobody reads": {func(_ *fixture, h *toolHost) {
			h.entries = []github.RepositoryAdvisory{published("GHSA-2", "medium", "everything before the fix")}
		}, "advisory-introduced verdict-missing", nil},
		"the advisories are refused": {func(_ *fixture, h *toolHost) { h.refused = github.ErrNotFound }, "advisories-unscanned incomplete-data verdict-missing", map[policy.Code]string{
			policy.AdvisoriesUnscanned: toolSaid + ": GitHub did not list the advisories of the tool's repository",
		}},
		"a comment was added behind the value": {func(f *fixture, _ *toolHost) {
			f.gitHub.contents[head+" "+workflowPath] = installing(oldCommit, "v1.2.3", "v1.2.4 # checked")
		}, "unexpected-change verdict-missing", nil},
		"a major version": {func(f *fixture, h *toolHost) {
			f.gitHub.pulls[0].Title = "Update dependency acme/tool to v2"
			f.gitHub.contents[head+" "+workflowPath] = installing(oldCommit, "v1.2.3", "v2.0.0")
			h.commits["v2.0.0"], h.releases = "five", append(h.releases, github.Release{Tag: "v2.0.0", PublishedAt: h.releases[0].PublishedAt})
		}, "not-allowed soaking verdict-missing", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, host := newToolFixture(t)
			f.soaked(t)
			test.change(f, host)
			f.ask(host)
			got := f.poll(t)
			if got.codes != test.codes || got.codeOutcome == policy.Merge {
				t.Errorf("got %+v, want %s", got, test.codes)
			}
			for code, want := range test.detail {
				if details := f.details(t, code); !slices.Equal(details, []string{want}) {
					t.Errorf("%s = %q", code, details)
				}
			}
		})
	}
}

func published(id, severity, versions string) github.RepositoryAdvisory {
	entry := github.RepositoryAdvisory{ID: id, Severity: severity}
	entry.Vulnerabilities = slices.Grow(entry.Vulnerabilities, 1)[:1]
	entry.Vulnerabilities[0].Range = versions
	return entry
}

// TestAnEntryOfTheGlobalDatabaseHoldsATool names a package in the policy. The
// repository of the tool publishes nothing about itself in any of the cases.
func TestAnEntryOfTheGlobalDatabaseHoldsATool(t *testing.T) {
	t.Parallel()

	const packages = "tool_inputs:\n  - {action: acme/tools, input: tool-version, repository: acme/tool, advisory_packages: [{ecosystem: go, name: example.org/tool}]}\n"
	entry := func(versions string) github.GlobalAdvisory {
		found := github.GlobalAdvisory{ID: "GHSA-1", Type: "reviewed", Severity: "low"}
		found.Vulnerabilities = slices.Grow(found.Vulnerabilities, 1)[:1]
		found.Vulnerabilities[0].Package.Ecosystem, found.Vulnerabilities[0].Package.Name, found.Vulnerabilities[0].Range = "go", "example.org/tool", versions
		return found
	}
	for name, test := range map[string]struct {
		inputs  string
		entries []github.GlobalAdvisory
		silent  error
		codes   string
		outcome policy.Outcome
		detail  string
	}{
		"new in this version":      {packages, []github.GlobalAdvisory{entry(">= 1.2.4")}, nil, "advisory-introduced verdict-missing", policy.Hold, toolSaid + ": new is GHSA-1 (low) in example.org/tool"},
		"in both versions":         {packages, []github.GlobalAdvisory{entry("<= 1.2.4")}, nil, "verdict-missing", policy.Merge, ""},
		"no entry":                 {packages, nil, nil, "verdict-missing", policy.Merge, ""},
		"no answer":                {packages, nil, github.ErrIncomplete, "advisories-unscanned incomplete-data verdict-missing", policy.Hold, toolSaid + ": the GitHub advisory database did not answer"},
		"the policy names nothing": {toolInputs, []github.GlobalAdvisory{entry(">= 1.2.4")}, github.ErrIncomplete, "verdict-missing", policy.Merge, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, host := newToolFixture(t)
			f.rules(t, strings.Replace(policyText, "[docker]", "[docker, github-releases]", 1)+test.inputs)
			f.soaked(t)
			host.global, host.silent = map[string][]github.GlobalAdvisory{"go reviewed example.org/tool": test.entries}, test.silent
			f.ask(host)
			if got := f.poll(t); got.codes != test.codes || got.codeOutcome != test.outcome {
				t.Errorf("got %+v, want %s", got, test.codes)
			}
			details := slices.Concat(f.details(t, policy.AdvisoryIntroduced), f.details(t, policy.AdvisoriesUnscanned))
			if strings.Join(details, "\n") != test.detail {
				t.Errorf("details = %q", details)
			}
		})
	}
}

// TestAnAdvisoryThatTheUpdateFixesHoldsNothing moves over the fix of an
// advisory, which is told and refuses nothing.
func TestAnAdvisoryThatTheUpdateFixesHoldsNothing(t *testing.T) {
	t.Parallel()

	f, host := newToolFixture(t)
	host.entries = []github.RepositoryAdvisory{published("GHSA-3", "critical", "<= 1.2.3")}
	f.soaked(t)
	f.ask(host)
	if got := f.poll(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
		t.Errorf("got %+v", got)
	}
}

func TestNobodyIsAskedAboutToolsUntilARuleNamesThem(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		rules string
		codes string
	}{
		"a list and no rule":               {policyText + toolInputs, "no-update unexpected-change verdict-missing workflow-change"},
		"a rule for actions and a list":    {strings.Replace(policyText, "[docker]", "[docker, github-actions]", 1) + toolInputs, "no-update unexpected-change verdict-missing"},
		"a rule and no list":               {strings.Replace(policyText, "[docker]", "[docker, github-releases]", 1), "no-update unexpected-change verdict-missing"},
		"a rule for another repository":    {strings.Replace(policyText, "{name: all, datasources: [docker]", "{name: all, repositories: [acme/elsewhere], datasources: [docker, github-releases]", 1) + toolInputs, "no-update unexpected-change verdict-missing workflow-change"},
		"a list that names another action": {strings.Replace(policyText, "[docker]", "[docker, github-releases]", 1) + strings.Replace(toolInputs, "acme/tools,", "acme/other,", 1), "no-update unexpected-change verdict-missing"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, host := newToolFixture(t)
			f.rules(t, test.rules)
			got := f.poll(t)
			if got.codeOutcome != policy.NeedsPerson || got.codes != test.codes || host.asked != 0 || len(f.stored(t)) != 0 {
				t.Errorf("got %+v after %d questions about the tool", got, host.asked)
			}
		})
	}
}

// TestARuleForToolsApprovesNoAction moves the action together with the version
// of its tool, under a policy that names only the releases of tools. The
// workflow is read, and the action finds no rule.
func TestARuleForToolsApprovesNoAction(t *testing.T) {
	t.Parallel()

	f, host := newToolFixture(t)
	f.options.Verdicts = verdicts{recommendation: review.Approve}
	f.gitHub.contents[head+" "+workflowPath] = installing(newCommit, "v1.2.4", "v1.2.4")
	f.soaked(t)
	f.ask(host)
	got := f.poll(t)
	if got.outcome != policy.NeedsPerson || got.codes != "not-allowed" {
		t.Fatalf("got %+v", got)
	}
	if details := f.details(t, policy.NotAllowed); !slices.Equal(details, []string{"no rule allows acme/tools v1.2.4 in .github/workflows/ci.yml"}) {
		t.Errorf("not allowed: %q", details)
	}
	f.gitHub.contents[head+" "+workflowPath] = installing(newCommit, "v1.2.4", "v1.2.3")
	f.gitHub.pulls[0].Title = "Bump acme/tools from 1.2.3 to 1.2.4"
	f.gitHub.pulls[0].HeadSHA = head
	if got := f.poll(t); got.outcome != policy.NeedsPerson || !strings.Contains(got.codes, "not-allowed") {
		t.Errorf("the action alone: %+v", got)
	}
}
