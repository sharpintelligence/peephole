package upstream_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

var errDown = errors.New("down")

type fakeActions struct {
	repository github.Repository
	tags       map[string]string
	releases   []github.Release
	older      []github.Release
	failures   map[string]error
	answerFor  string
}

func (f fakeActions) Repository(context.Context, string) (github.Repository, error) {
	return f.repository, f.failures["repository"]
}

func (f fakeActions) TagCommit(_ context.Context, repository, tag string) (string, error) {
	if repository != "acme/tools" {
		return "", errDown
	}
	if commit, found := f.tags[tag]; found {
		return commit, f.failures["tag"]
	}
	return "", errors.Join(f.failures["tag"], github.ErrNotFound)
}

func (f fakeActions) Tags(_ context.Context, _, prefix string) ([]github.Tag, error) {
	var found []github.Tag
	for tag := range f.tags {
		if strings.HasPrefix(tag, prefix) {
			found = append(found, github.Tag{Name: tag})
		}
	}
	return found, f.failures["tags"]
}

func (f fakeActions) Releases(context.Context, string) ([]github.Release, error) {
	return f.releases, f.failures["releases"]
}

func (f fakeActions) Release(_ context.Context, _, tag string) (github.Release, error) {
	for _, release := range append(slices.Clone(f.releases), f.older...) {
		if release.Tag == tag || tag == f.answerFor {
			return release, f.failures["release"]
		}
	}
	return github.Release{}, errors.Join(f.failures["release"], github.ErrNotFound)
}

func TestActions(t *testing.T) {
	t.Parallel()

	published := now.AddDate(0, 0, -10)
	released := func(tag string, after time.Duration) github.Release {
		at := published.Add(after)
		return github.Release{Tag: tag, PublishedAt: &at}
	}
	matches := outcome{availability: facts.Available, content: facts.ContentMatches, published: true}
	with := func(change func(*outcome)) outcome {
		changed := matches
		change(&changed)
		return changed
	}
	for name, test := range map[string]struct {
		change func(*fakeActions)
		want   outcome
	}{
		"released":                {func(*fakeActions) {}, matches},
		"tag without a release":   {func(f *fakeActions) { f.releases = nil }, with(func(o *outcome) { o.published = false })},
		"release without a date":  {func(f *fakeActions) { f.releases[0].PublishedAt = nil }, with(func(o *outcome) { o.published = false })},
		"tag on another commit":   {func(f *fakeActions) { f.tags["v1.2.4"] = "other" }, with(func(o *outcome) { o.content = facts.ContentDiffers })},
		"no such tag":             {func(f *fakeActions) { delete(f.tags, "v1.2.4") }, missing},
		"marked as a pre-release": {func(f *fakeActions) { f.releases[0].Prerelease = true }, with(func(o *outcome) { o.withdrawn = "its publisher marks the release as a pre-release" })},
		"replaced within days":    {func(f *fakeActions) { f.releases = append(f.releases, released("v1.2.5", 71*time.Hour)) }, with(func(o *outcome) { o.superseded = "v1.2.5" })},
		"replaced later":          {func(f *fakeActions) { f.releases = append(f.releases, released("v1.2.5", 73*time.Hour)) }, matches},
		"followed by a draft": {func(f *fakeActions) {
			f.releases = append(f.releases, github.Release{Tag: "v1.2.5", Draft: true, PublishedAt: &published})
		}, matches},
		"followed by a candidate": {func(f *fakeActions) {
			f.releases = append(f.releases, github.Release{Tag: "v1.2.5", Prerelease: true, PublishedAt: &published}, github.Release{Tag: "v1.2.6"})
		}, matches},
		"private repository": {func(f *fakeActions) { f.repository.Public = false }, unsupported},
		"renamed repository": {func(f *fakeActions) { f.repository.FullName = "mallory/tools" }, unsupported},
		"no such repository": {func(f *fakeActions) { f.failures["repository"] = github.ErrNotFound }, unsupported},
		"repository unknown": {func(f *fakeActions) { f.failures["repository"] = errDown }, unreachable},
		"tag unknown":        {func(f *fakeActions) { f.failures["tag"] = errDown }, unreachable},
		"tags unknown":       {func(f *fakeActions) { f.failures["tags"] = errDown }, unreachable},
		"releases unknown":   {func(f *fakeActions) { f.failures["releases"] = errDown }, unreachable},
		"release unknown":    {func(f *fakeActions) { f.failures["release"] = errDown }, unreachable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			actions := fakeActions{
				repository: github.Repository{FullName: "acme/tools", Public: true}, tags: map[string]string{"v1.2.4": "new"},
				releases: []github.Release{released("v1.2.4", 0)}, failures: map[string]error{},
			}
			test.change(&actions)
			resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
			got := describe(resolver.Resolve(t.Context(), facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools/setup", NewVersion: "v1.2.4", NewDigest: "new"}, upstream.PollAnswerAge))
			if got != test.want {
				t.Errorf("got  %+v\nwant %+v", got, test.want)
			}
		})
	}
}

// following says what the resolver found out about newer releases.
func following(release facts.Release) string {
	var names []string
	for _, newer := range release.Newer {
		names = append(names, newer.Version)
	}
	return strings.Join(append([]string{release.TagsUnlisted}, names...), " ")
}

func TestNewerReleasesOfActions(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		version  string
		tags     string
		releases string
		marked   string
		failure  error
		want     string
		listed   bool
	}{
		"none":                             {"v1.2.4", "v1 v1.2.3 v1.3.0", "", "", nil, "", true},
		"two, the highest first":           {"v1.2.4", "v1.2.5 v1.2.10", "v1.2.5 v1.2.10", "", nil, " v1.2.10 v1.2.5", true},
		"a pre-release by its name":        {"v1.2.4", "v1.2.5-rc.1", "", "", nil, "", true},
		"marked as a pre-release":          {"v1.2.4", "v1.2.5 v1.2.6", "v1.2.5", "v1.2.6", nil, " v1.2.5", true},
		"is itself marked so":              {"v1.2.4", "v1.2.5", "v1.2.5", "v1.2.4", nil, " v1.2.5", true},
		"no releases at all":               {"v1.2.4", "v1.2.5 v1.2.6", "", "", nil, " v1.2.6 v1.2.5", true},
		"releases of another line":         {"v1.2.4", "v1.2.5", "v1.3.0 v2.0.0", "", nil, " v1.2.5", true},
		"a tag without its release":        {"v1.2.4", "v1.2.5", "v1.2.4", "", nil, "", true},
		"only an earlier one has one":      {"v1.2.4", "v1.2.5", "v1.2.3", "", nil, "", true},
		"only some have one":               {"v1.2.4", "v1.2.5 v1.2.6", "v1.2.5", "", nil, " v1.2.5", true},
		"the next one has no v":            {"v1.2.4", "1.2.5", "1.2.5", "", nil, " 1.2.5", true},
		"only the next one has a v":        {"1.2.4", "v1.2.5", "v1.2.5", "", nil, " v1.2.5", true},
		"written both ways":                {"v1.2.4", "v1.2.5 1.2.5", "1.2.5", "", nil, " v1.2.5", true},
		"a pre-release under another name": {"v1.2.4", "v1.2.5 1.2.5", "v1.2.4", "1.2.5", nil, "", true},
		"two numbers":                      {"v1.2", "v1.3 v2.0", "", "", nil, " v1.3", true},
		"other numbers in the suffix":      {"v1.2.4-node20", "v1.2.5-node24 v1.2.3-node20", "", "", nil, "", true},
		"two numbers that move":            {"v1.2", "v1.3 1.2.1", "", "", nil, "", true},
		"a tag that moves":                 {"v1", "v2", "", "", nil, "", false},
		"a list that is too long":          {"v1.2.4", "v1.2.5", "", "", github.ErrIncomplete, "the registry gave no usable list", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			actions := fakeActions{repository: github.Repository{FullName: "acme/tools", Public: true}, tags: map[string]string{test.version: "new"}, failures: map[string]error{"tags": test.failure}}
			for _, tag := range strings.Fields(test.tags) {
				actions.tags[tag] = "other"
			}
			for _, tag := range strings.Fields(test.releases) {
				actions.releases = append(actions.releases, github.Release{Tag: tag})
			}
			if test.marked != "" {
				actions.releases = append(actions.releases, github.Release{Tag: test.marked, Prerelease: true})
			}
			wantNewer(t, actions, test.version, test.want, test.listed)
		})
	}
}

func TestNewerReleasesOfActionsHaveTheirDates(t *testing.T) {
	t.Parallel()

	at := now.AddDate(0, 0, -3)
	actions := fakeActions{
		repository: github.Repository{FullName: "acme/tools", Public: true}, failures: map[string]error{},
		tags:     map[string]string{"v1.2.3": "a", "v1.2.4": "new", "1.2.5": "b", "v1.2.6": "c", "v1.3.0": "d", "v1": "d"},
		releases: []github.Release{{Tag: "1.2.5", PublishedAt: &at}, {Tag: "v1.2.6"}},
	}
	resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
	release, err := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", NewVersion: "v1.2.4", NewDigest: "new"}, upstream.PollAnswerAge)
	slices.Sort(release.LineTags)
	if err != nil || len(release.Newer) != 2 || release.Newer[0].PublishedAt != nil || release.Newer[1].PublishedAt == nil || !release.Newer[1].PublishedAt.Equal(at) || !slices.Equal(release.LineTags, []string{"1.2.5", "v1.2.3", "v1.2.4", "v1.2.6"}) {
		t.Errorf("release = %+v, %v", release, err)
	}
}

func wantNewer(t *testing.T, actions fakeActions, current, want string, listed bool) {
	t.Helper()
	resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
	release, err := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", NewVersion: current, NewDigest: "new"}, upstream.PollAnswerAge)
	if err != nil || release.Availability != facts.Available || following(release) != want || release.TagsListed != listed || current != "v1" && !release.TagsListedAt.Equal(now) {
		t.Errorf("newer = %q, want %q, %+v, %v", following(release), want, release, err)
	}
}

// TestReleasesThatAreNotAmongTheNewest has an old line: GitHub lists only the
// newest 100 releases, and the one of the updated version is not there.
func TestReleasesThatAreNotAmongTheNewest(t *testing.T) {
	t.Parallel()

	actions := fakeActions{repository: github.Repository{FullName: "acme/tools", Public: true}, tags: map[string]string{"v1.2.4": "new", "v1.2.5": "other", "v1.2.6": "other", "v1.2.7": "other"}, failures: map[string]error{}}
	for number := range 100 {
		actions.releases = append(actions.releases, github.Release{Tag: fmt.Sprintf("v9.0.%d", number)})
	}
	wantNewer(t, actions, "v1.2.4", " v1.2.7 v1.2.6 v1.2.5", true)
	actions.older = []github.Release{{Tag: "v1.2.4"}}
	wantNewer(t, actions, "v1.2.4", "", true)
	actions.older = []github.Release{{Tag: "v1.2.4"}, {Tag: "v1.2.5"}, {Tag: "v1.2.6", Prerelease: true}}
	wantNewer(t, actions, "v1.2.4", " v1.2.5", true)
	actions.failures["release"] = errDown
	resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
	if release, err := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", NewVersion: "v1.2.4", NewDigest: "new"}, upstream.PollAnswerAge); err == nil || release.TagsListed && len(release.Newer) == 0 {
		t.Errorf("release = %+v, %v", release, err)
	}
}

func TestAnAnswerWithoutACommitIsToldApartFromNoAnswer(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(*fakeActions)
		want   bool
	}{
		"public":             {func(*fakeActions) {}, false},
		"private repository": {func(f *fakeActions) { f.repository.Public = false }, true},
		"renamed repository": {func(f *fakeActions) { f.repository.FullName = "mallory/tools" }, true},
		"no such repository": {func(f *fakeActions) { f.failures["repository"] = github.ErrNotFound }, true},
		"repository unknown": {func(f *fakeActions) { f.failures["repository"] = errDown }, false},
		"no such tag":        {func(f *fakeActions) { delete(f.tags, "v1.2.4") }, false},
		"tag on a tree": {func(f *fakeActions) {
			f.failures["tag"] = fmt.Errorf("read tag: %w: it points to a %q", github.ErrIncomplete, "tree")
		}, true},
		"tag unknown": {func(f *fakeActions) { f.failures["tag"] = errDown }, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			actions := fakeActions{repository: github.Repository{FullName: "acme/tools", Public: true}, tags: map[string]string{"v1.2.4": "new"}, failures: map[string]error{}}
			test.change(&actions)
			resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
			release, _ := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools/setup", NewVersion: "v1.2.4", NewDigest: "new"}, upstream.PollAnswerAge)
			if release.NotServed != test.want {
				t.Errorf("no commit = %v, want %v", release.NotServed, test.want)
			}
			if test.want && (release.ServedDigest != "" || release.Availability == facts.Available || release.Availability == facts.Missing) {
				t.Errorf("release = %+v, want no commit and no answer to decide on", release)
			}
		})
	}
}

func TestActionsNeedSomebodyToAsk(t *testing.T) {
	t.Parallel()

	resolver := upstream.New(nil, "", func() time.Time { return now })
	if got := describe(resolver.Resolve(t.Context(), facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", NewVersion: "v1.2.4"}, 0)); got != unsupported {
		t.Errorf("got %+v", got)
	}
	if release, _ := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", NewVersion: "v1.2.4"}, 0); release.NotServed {
		t.Error("an action that nobody was asked about counts as an answer without a commit")
	}
}
