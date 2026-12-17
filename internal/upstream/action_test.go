package upstream_test

import (
	"context"
	"errors"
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
	failures   map[string]error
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
	for _, release := range f.releases {
		if release.Tag == tag {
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
		version string
		tags    []string
		marked  string
		failure error
		want    string
		listed  bool
	}{
		"none":                      {"v1.2.4", []string{"v1", "v1.2.3", "v1.3.0", "1.2.5"}, "", nil, "", true},
		"two, the highest first":    {"v1.2.4", []string{"v1.2.5", "v1.2.10"}, "", nil, " v1.2.10 v1.2.5", true},
		"a pre-release by its name": {"v1.2.4", []string{"v1.2.5-rc.1"}, "", nil, "", true},
		"marked as a pre-release":   {"v1.2.4", []string{"v1.2.5", "v1.2.6"}, "v1.2.6", nil, " v1.2.5", true},
		"is itself marked so":       {"v1.2.4", []string{"v1.2.5"}, "v1.2.4", nil, " v1.2.5", true},
		"two numbers":               {"v1.2", []string{"v1.3", "v2.0"}, "", nil, " v1.3", true},
		"two numbers that move":     {"v1.2", []string{"v1.3", "v1.2.1"}, "", nil, "", true},
		"a tag that moves":          {"v1", []string{"v2"}, "", nil, "", false},
		"a list that is too long":   {"v1.2.4", []string{"v1.2.5"}, "", github.ErrIncomplete, "the registry gave no usable list", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			actions := fakeActions{repository: github.Repository{FullName: "acme/tools", Public: true}, tags: map[string]string{test.version: "new"}, failures: map[string]error{"tags": test.failure}}
			for _, tag := range test.tags {
				actions.tags[tag] = "other"
			}
			if test.marked != "" {
				actions.releases = []github.Release{{Tag: test.marked, Prerelease: true}}
			}
			actions.releases = append(actions.releases, github.Release{Tag: "v1.2.5"})
			resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
			release, err := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", NewVersion: test.version, NewDigest: "new"}, upstream.PollAnswerAge)
			if err != nil || release.Availability != facts.Available || following(release) != test.want || release.TagsListed != test.listed || test.version != "v1" && !release.TagsListedAt.Equal(now) {
				t.Errorf("newer = %q, %+v, %v", following(release), release, err)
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
}
