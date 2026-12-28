package upstream_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/miselock/miselocktest"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

func toolUpdate(value, pattern string) facts.Update {
	return facts.Update{
		Datasource: facts.GitHubReleases, Package: "acme/tools", OldVersion: "v1.2.3", NewVersion: value,
		Tool: &facts.ToolInput{Action: "acme/setup-tool", Input: "tool-version", ReleaseTag: pattern},
	}
}

func toolFiles() []github.Asset {
	return []github.Asset{
		{Name: "tool_linux_amd64.tar.gz", Size: 4096, Digest: "sha256:aa", URL: "https://downloads.example/a"},
		{Name: "checksums.txt", Size: 120, Digest: "sha256:bb", URL: "https://downloads.example/b"},
	}
}

func TestToolReleases(t *testing.T) {
	t.Parallel()

	published := now.AddDate(0, 0, -10)
	released := func(tag string, after time.Duration) github.Release {
		at := published.Add(after)
		return github.Release{Tag: tag, PublishedAt: &at}
	}
	found := outcome{availability: facts.Available, published: true}
	with := func(change func(*outcome)) outcome {
		changed := found
		change(&changed)
		return changed
	}
	for name, test := range map[string]struct {
		change func(*fakeActions)
		want   outcome
	}{
		"released":                 {func(*fakeActions) {}, found},
		"no release for the tag":   {func(f *fakeActions) { f.releases = nil }, missing},
		"a release and no tag":     {func(f *fakeActions) { delete(f.tags, "v1.2.4") }, missing},
		"a release of another tag": {func(f *fakeActions) { f.releases[0].Tag = "V1.2.4"; f.answerFor = "v1.2.4" }, missing},
		"a draft":                  {func(f *fakeActions) { f.releases[0].Draft = true }, with(func(o *outcome) { o.withdrawn = "its publisher has not published the release, which is a draft" })},
		"marked as a pre-release":  {func(f *fakeActions) { f.releases[0].Prerelease = true }, with(func(o *outcome) { o.withdrawn = "its publisher marks the release as a pre-release" })},
		"release without a date":   {func(f *fakeActions) { f.releases[0].PublishedAt = nil }, with(func(o *outcome) { o.published = false })},
		"replaced within days":     {func(f *fakeActions) { f.releases = append(f.releases, released("v1.2.5", 71*time.Hour)) }, with(func(o *outcome) { o.superseded = "v1.2.5" })},
		"replaced later":           {func(f *fakeActions) { f.releases = append(f.releases, released("v1.2.5", 73*time.Hour)) }, found},
		"followed by a draft": {func(f *fakeActions) {
			f.releases = append(f.releases, github.Release{Tag: "v1.2.5", Draft: true, PublishedAt: &published})
		}, found},
		"followed by a candidate": {func(f *fakeActions) {
			f.releases = append(f.releases, github.Release{Tag: "v1.2.5", Prerelease: true, PublishedAt: &published})
		}, found},
		"followed by a release candidate by its name": {func(f *fakeActions) { f.releases = append(f.releases, released("v1.2.5-rc.1", time.Hour)) }, found},
		"followed under another form of tag": {func(f *fakeActions) {
			f.releases = append(f.releases, released("1.2.5", time.Hour), released("chart-1.2.5", time.Hour))
		}, found},
		"private repository": {func(f *fakeActions) { f.repository.Public = false }, unsupported},
		"renamed repository": {func(f *fakeActions) { f.repository.FullName = "mallory/tools" }, unsupported},
		"no such repository": {func(f *fakeActions) { f.failures["repository"] = github.ErrNotFound }, unsupported},
		"more files than a release can have": {func(f *fakeActions) {
			f.releases[0].Assets = make([]github.Asset, 1001)
		}, unsupported},
		"repository unknown": {func(f *fakeActions) { f.failures["repository"] = errDown }, unreachable},
		"tag unknown":        {func(f *fakeActions) { f.failures["tag"] = errDown }, unreachable},
		"tags unknown":       {func(f *fakeActions) { f.failures["tags"] = errDown }, unreachable},
		"releases unknown":   {func(f *fakeActions) { f.failures["releases"] = errDown }, unreachable},
		"release unknown":    {func(f *fakeActions) { f.failures["release"] = errDown }, unreachable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			actions := fakeActions{
				repository: github.Repository{ID: 7, FullName: "acme/tools", Public: true}, tags: map[string]string{"v1.2.4": "commit"},
				releases: []github.Release{released("v1.2.4", 0)}, failures: map[string]error{},
			}
			actions.releases[0].Assets = toolFiles()
			test.change(&actions)
			resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
			release, err := resolver.Resolve(t.Context(), toolUpdate("v1.2.4", facts.DefaultToolTag), upstream.PollAnswerAge)
			if got := describe(release, err); got != test.want {
				t.Errorf("got  %+v\nwant %+v", got, test.want)
			}
			if release.Source != "https://github.com/acme/tools/releases/tag/v1.2.4" {
				t.Errorf("source = %s", release.Source)
			}
			if test.want == found && (release.RepositoryID != 7 || !strings.HasPrefix(release.ServedDigest, "sha256:") || release.Content != "") {
				t.Errorf("release = %+v", release)
			}
		})
	}
}

// TestAToolThatGitHubDoesNotServeIsToldApartFromNoAnswer marks the answers
// that say the release of a tool cannot be had, and no others.
func TestAToolThatGitHubDoesNotServeIsToldApartFromNoAnswer(t *testing.T) {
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
		"no release":         {func(f *fakeActions) { f.releases = nil }, false},
		"no such tag":        {func(f *fakeActions) { delete(f.tags, "v1.2.4") }, false},
		"tag on a tree": {func(f *fakeActions) {
			f.failures["tag"] = fmt.Errorf("read tag: %w: it points to a %q", github.ErrIncomplete, "tree")
		}, true},
		"tag unknown": {func(f *fakeActions) { f.failures["tag"] = errDown }, false},
		"more files than a release can have": {func(f *fakeActions) {
			f.releases[0].Assets = make([]github.Asset, 1001)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			published := now.AddDate(0, 0, -10)
			actions := fakeActions{
				repository: github.Repository{ID: 7, FullName: "acme/tools", Public: true}, tags: map[string]string{"v1.2.4": "commit"},
				releases: []github.Release{{Tag: "v1.2.4", PublishedAt: &published, Assets: toolFiles()}}, failures: map[string]error{},
			}
			test.change(&actions)
			resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
			release, _ := resolver.Resolve(t.Context(), toolUpdate("v1.2.4", facts.DefaultToolTag), upstream.PollAnswerAge)
			if release.NotServed != test.want {
				t.Errorf("not served = %v, want %v", release.NotServed, test.want)
			}
			if test.want && (release.ServedDigest != "" || release.Availability == facts.Available || release.Availability == facts.Missing) {
				t.Errorf("release = %+v, want nothing served and no answer to decide on", release)
			}
		})
	}
}

// TestTheTagOfAToolComesFromItsPattern asks for the four ways in which
// workflows write such a version, and for a repository with tags of its own form.
func TestTheTagOfAToolComesFromItsPattern(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		value, pattern, tag string
		want                facts.Availability
	}{
		"a value with a v":                      {"v3.1.7", facts.DefaultToolTag, "v3.1.7", facts.Available},
		"a calendar version without a v":        {"2026.12.17", facts.DefaultToolTag, "v2026.12.17", facts.Available},
		"the version of a linter":               {"v2.15.0", facts.DefaultToolTag, "v2.15.0", facts.Available},
		"the version of a scanner":              {"v1.58.0", facts.DefaultToolTag, "v1.58.0", facts.Available},
		"tags without a v":                      {"v1.2.4", facts.VersionMark, "1.2.4", facts.Available},
		"tags with a prefix":                    {"1.2.4", "cli/v" + facts.VersionMark, "cli/v1.2.4", facts.Available},
		"only the other spelling has a release": {"1.2.4", facts.DefaultToolTag, "1.2.4", facts.Missing},
		"only the spelling with a v has one":    {"v1.2.4", facts.VersionMark, "v1.2.4", facts.Missing},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			actions := fakeActions{
				repository: github.Repository{ID: 7, FullName: "acme/tools", Public: true}, tags: map[string]string{test.tag: "commit"},
				releases: []github.Release{{Tag: test.tag, PublishedAt: &now}}, failures: map[string]error{},
			}
			resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
			release, err := resolver.Resolve(t.Context(), toolUpdate(test.value, test.pattern), upstream.PollAnswerAge)
			if err != nil || release.Availability != test.want {
				t.Errorf("release = %+v, %v", release, err)
			}
			if test.want == facts.Available && !strings.HasSuffix(release.Source, "/releases/tag/"+test.tag) {
				t.Errorf("source = %s", release.Source)
			}
		})
	}
}

func TestNewerReleasesOfTools(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		value, pattern string
		tags           string
		releases       string
		marked         string
		failure        error
		want           string
		listed         bool
	}{
		"none":                              {"v1.2.4", "v{version}", "v1.2.3 v1.3.0 v2.0.0", "", "", nil, "", true},
		"two, the highest first":            {"v1.2.4", "v{version}", "v1.2.5 v1.2.10", "v1.2.5 v1.2.10", "", nil, " v1.2.10 v1.2.5", true},
		"a value without a v":               {"1.2.4", "v{version}", "v1.2.5", "v1.2.5", "", nil, " v1.2.5", true},
		"a tag without its release":         {"v1.2.4", "v{version}", "v1.2.5", "", "", nil, "", true},
		"only some have a release":          {"v1.2.4", "v{version}", "v1.2.5 v1.2.6", "v1.2.5", "", nil, " v1.2.5", true},
		"marked as a pre-release":           {"v1.2.4", "v{version}", "v1.2.5 v1.2.6", "v1.2.5", "v1.2.6", nil, " v1.2.5", true},
		"a pre-release by its name":         {"v1.2.4", "v{version}", "v1.2.5-rc.1", "v1.2.5-rc.1", "", nil, "", true},
		"a tag of another form":             {"v1.2.4", "v{version}", "1.2.5 chart-1.2.5", "1.2.5 chart-1.2.5", "", nil, "", true},
		"tags with a prefix":                {"1.2.4", "cli/v{version}", "cli/v1.2.5 v1.2.6 cli/v1.2.7-rc.1", "cli/v1.2.5 v1.2.6 cli/v1.2.7-rc.1", "", nil, " cli/v1.2.5", true},
		"tags with an ending":               {"v1.2.4", "{version}-final", "1.2.5-final 1.2.6", "1.2.5-final 1.2.6", "", nil, " 1.2.5-final", true},
		"a calendar version":                {"2026.12.17", "v{version}", "v2026.12.18 v2026.12.9 v2026.11.30", "v2026.12.18 v2026.12.9", "", nil, " v2026.12.18", true},
		"a list that is too long":           {"v1.2.4", "v{version}", "v1.2.5", "v1.2.5", "", github.ErrIncomplete, "the registry gave no usable list", false},
		"a version that counts no releases": {"2026.05.1", "v{version}", "v2026.05.2", "v2026.05.2", "", nil, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			update := toolUpdate(test.value, test.pattern)
			own := update.Tool.Tag(test.value)
			actions := fakeActions{
				repository: github.Repository{ID: 7, FullName: "acme/tools", Public: true}, tags: map[string]string{own: "commit"},
				releases: []github.Release{{Tag: own}}, failures: map[string]error{"tags": test.failure},
			}
			for _, tag := range strings.Fields(test.tags) {
				actions.tags[tag] = "other"
			}
			for _, tag := range strings.Fields(test.releases) {
				actions.releases = append(actions.releases, github.Release{Tag: tag})
			}
			if test.marked != "" {
				actions.releases = append(actions.releases, github.Release{Tag: test.marked, Prerelease: true})
			}
			resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
			release, err := resolver.Resolve(t.Context(), update, upstream.PollAnswerAge)
			if err != nil || release.Availability != facts.Available || following(release) != test.want || release.TagsListed != test.listed {
				t.Errorf("newer = %q, want %q, %+v, %v", following(release), test.want, release, err)
			}
		})
	}
}

// TestWhatIsWatchedOfARelease changes one thing of a release at a time. The
// commit of the tag and the files count, and nothing else does. The recorded
// value is the SHA-256 of
// {"commit":"commit","files":[{"name":"checksums.txt","size":120,"digest":"sha256:bb"},{"name":"tool_linux_amd64.tar.gz","size":4096,"digest":"sha256:aa"}]}.
func TestWhatIsWatchedOfARelease(t *testing.T) {
	t.Parallel()

	watched := func(change func(*fakeActions)) string {
		actions := fakeActions{
			repository: github.Repository{ID: 7, FullName: "acme/tools", Public: true}, tags: map[string]string{"v1.2.4": "commit"},
			releases: []github.Release{{Tag: "v1.2.4", PublishedAt: &now, Body: "notes", URL: "https://github.com/acme/tools/releases/tag/v1.2.4", Assets: toolFiles()}}, failures: map[string]error{},
		}
		change(&actions)
		resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
		release, err := resolver.Resolve(t.Context(), toolUpdate("v1.2.4", facts.DefaultToolTag), upstream.PollAnswerAge)
		if err != nil || release.ServedDigest == "" {
			t.Fatalf("release = %+v, %v", release, err)
		}
		return release.ServedDigest
	}
	first := watched(func(*fakeActions) {})
	later := now.Add(time.Hour)
	for name, change := range map[string]func(*fakeActions){
		"nothing":                     func(*fakeActions) {},
		"the notes":                   func(f *fakeActions) { f.releases[0].Body = "other notes" },
		"the date of its last change": func(f *fakeActions) { f.releases[0].UpdatedAt = &later },
		"the date of publication":     func(f *fakeActions) { f.releases[0].PublishedAt = &later },
		"the addresses":               func(f *fakeActions) { f.releases[0].Assets[0].URL = "https://elsewhere.example/a" },
		"the order of the files": func(f *fakeActions) {
			f.releases[0].Assets[0], f.releases[0].Assets[1] = f.releases[0].Assets[1], f.releases[0].Assets[0]
		},
		"marked as immutable": func(f *fakeActions) { f.releases[0].Immutable = true },
	} {
		if got := watched(change); got != first {
			t.Errorf("%s: the release counts as changed", name)
		}
	}
	for name, change := range map[string]func(*fakeActions){
		"the commit of the tag": func(f *fakeActions) { f.tags["v1.2.4"] = "another" },
		"the content of a file": func(f *fakeActions) { f.releases[0].Assets[0].Digest = "sha256:cc" },
		"the size of a file":    func(f *fakeActions) { f.releases[0].Assets[0].Size++ },
		"the name of a file":    func(f *fakeActions) { f.releases[0].Assets[1].Name = "checksums.sha256" },
		"a file is added": func(f *fakeActions) {
			f.releases[0].Assets = append(f.releases[0].Assets, github.Asset{Name: "tool.sig", Size: 1})
		},
		"a file is removed":     func(f *fakeActions) { f.releases[0].Assets = f.releases[0].Assets[:1] },
		"all files are removed": func(f *fakeActions) { f.releases[0].Assets = nil },
	} {
		if got := watched(change); got == first {
			t.Errorf("%s: the release counts as the same", name)
		}
	}
	const recorded = "sha256:20242a7a0b7b8089311f7789c40477e3d5b03e94d532da9a37d2b9ad361bc3e9"
	if first != recorded {
		t.Errorf("the fingerprint is %s, want %s: with another form, every release that was seen before counts as changed", first, recorded)
	}
}

func TestToolsNeedSomebodyToAsk(t *testing.T) {
	t.Parallel()

	resolver := upstream.New(nil, "", func() time.Time { return now })
	if got := describe(resolver.Resolve(t.Context(), toolUpdate("v1.2.4", facts.DefaultToolTag), 0)); got != unsupported {
		t.Errorf("got %+v", got)
	}
	unnamed := toolUpdate("v1.2.4", facts.DefaultToolTag)
	unnamed.Tool = nil
	if got := describe(resolver.WithActions(fakeActions{}).Resolve(t.Context(), unnamed, 0)); got != unsupported {
		t.Errorf("got %+v", fmt.Sprint(got))
	}
}

// TestALockFileIsComparedWithTheFilesOfTheRelease changes the release under a
// lock file that agrees with it, or the lock file itself.
func TestALockFileIsComparedWithTheFilesOfTheRelease(t *testing.T) {
	t.Parallel()

	quill := miselocktest.Tool{Name: "quill", Repository: "acme/tools", Version: "1.2.4"}
	for name, test := range map[string]struct {
		change func(*github.Release, *facts.Update)
		want   string
	}{
		"every file":                      {func(*github.Release, *facts.Update) {}, ""},
		"no address at the API is locked": {func(_ *github.Release, u *facts.Update) { u.LockedArtifacts[2].APIURL = "" }, ""},
		"another checksum":                {func(_ *github.Release, u *facts.Update) { u.LockedArtifacts[2].Checksum = "sha256:other" }, "the checksum for linux-x64 is not the one that GitHub states for the file"},
		"the last one differs": {func(_ *github.Release, u *facts.Update) {
			u.LockedArtifacts[6].Checksum = u.LockedArtifacts[0].Checksum
		}, "the checksum for windows-x64 is not the one that GitHub states for the file"},
		"the address of another release": {func(_ *github.Release, u *facts.Update) {
			u.LockedArtifacts[0].URL = quill.At("1.2.3").Asset("linux-arm64").URL
		}, "the address for linux-arm64 is not that of one file of the release"},
		"the address of another repository": {func(_ *github.Release, u *facts.Update) {
			u.LockedArtifacts[0].URL = strings.Replace(u.LockedArtifacts[0].URL, "acme/", "mallory/", 1)
		}, "the address for linux-arm64 is not that of one file of the release"},
		"the address in another case": {func(_ *github.Release, u *facts.Update) {
			u.LockedArtifacts[0].URL = strings.Replace(u.LockedArtifacts[0].URL, "acme/", "Acme/", 1)
		}, "the address for linux-arm64 is not that of one file of the release"},
		"a file that GitHub has no checksum of": {func(r *github.Release, u *facts.Update) {
			r.Assets[0].Digest, u.LockedArtifacts[0].Checksum = "", ""
		}, "GitHub states no checksum of the file for linux-arm64"},
		"two files with one address": {func(r *github.Release, _ *facts.Update) { r.Assets = append(r.Assets, r.Assets[0]) }, "the address for linux-arm64 is not that of one file of the release"},
		"no files":                   {func(r *github.Release, _ *facts.Update) { r.Assets = nil }, "the address for linux-arm64 is not that of one file of the release"},
		"the API names another file of the release": {func(_ *github.Release, u *facts.Update) {
			u.LockedArtifacts[0].APIURL = u.LockedArtifacts[6].APIURL
		}, "the address at GitHub's API for linux-arm64 is not that of the same file"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			published := now.AddDate(0, 0, -10)
			actions := fakeActions{
				repository: github.Repository{ID: 7, FullName: "acme/tools", Public: true}, tags: map[string]string{"v1.2.4": "commit"},
				releases: []github.Release{{Tag: "v1.2.4", PublishedAt: &published, Assets: quill.Assets()}}, failures: map[string]error{},
			}
			update := lockedUpdate(quill)
			test.change(&actions.releases[0], &update)
			resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
			release, err := resolver.Resolve(t.Context(), update, upstream.PollAnswerAge)
			want := facts.ContentMatches
			if test.want != "" {
				want = facts.ContentDiffers
			}
			if err != nil || release.Availability != facts.Available || release.Lock != want || release.LockProblem != test.want {
				t.Errorf("release = %+v, %v", release, err)
			}
		})
	}
}

func lockedUpdate(tool miselocktest.Tool) facts.Update {
	update := toolUpdate(tool.Version, facts.DefaultToolTag)
	update.Tool = &facts.ToolInput{Manager: facts.Mise, Name: tool.Name, ReleaseTag: facts.DefaultToolTag}
	for _, platform := range miselocktest.Platforms() {
		asset := tool.Asset(platform)
		update.LockedArtifacts = append(update.LockedArtifacts, facts.LockedArtifact{Platform: platform, URL: asset.URL, APIURL: asset.APIURL, Checksum: asset.Digest})
	}
	return update
}

// TestAnAnswerAboutOneLockFileIsNoneAboutAnother asks one resolver about the
// same release with and without a lock file, and with one that differs.
func TestAnAnswerAboutOneLockFileIsNoneAboutAnother(t *testing.T) {
	t.Parallel()

	quill := miselocktest.Tool{Name: "quill", Repository: "acme/tools", Version: "1.2.4"}
	actions := fakeActions{
		repository: github.Repository{ID: 7, FullName: "acme/tools", Public: true}, tags: map[string]string{"v1.2.4": "commit"},
		releases: []github.Release{{Tag: "v1.2.4", PublishedAt: &now, Assets: quill.Assets()}}, failures: map[string]error{},
	}
	resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
	inBoth := lockedUpdate(quill)
	inBoth.Tool.Action, inBoth.Tool.Input = "acme/setup-tools", "version"
	differs := lockedUpdate(quill)
	differs.LockedArtifacts[6].Checksum = "sha256:other"
	var digests []string
	for _, test := range []struct {
		update facts.Update
		want   facts.ContentState
	}{{inBoth, facts.ContentMatches}, {differs, facts.ContentDiffers}, {toolUpdate("1.2.4", facts.DefaultToolTag), ""}, {lockedUpdate(quill), facts.ContentMatches}} {
		release, err := resolver.Resolve(t.Context(), test.update, upstream.PollAnswerAge)
		if err != nil || release.Lock != test.want {
			t.Errorf("lock = %q, want %q, %v", release.Lock, test.want, err)
		}
		digests = append(digests, release.ServedDigest)
	}
	if slices.Sort(digests); digests[0] == "" || digests[0] != digests[3] {
		t.Errorf("the release has another fingerprint with a lock file: %q", digests)
	}
}
