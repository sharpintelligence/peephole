package controller_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/pypi/pypitest"
	"github.com/sharpintelligence/peephole/internal/upstream"
	"github.com/sharpintelligence/peephole/internal/upstream/registrytest"
)

// absence is a version that its registry can stop having, and have again.
type absence struct {
	*fixture
	gone, back func()
}

func absentAction(t *testing.T) absence {
	t.Helper()
	f, host := newActionFixture(t)
	ask := func() { f.options.Releases = upstream.New(nil, "", time.Now).WithActions(host) }
	return absence{f, func() { delete(host.tags, "v1.2.4"); ask() }, func() { host.tags["v1.2.4"] = newCommit; ask() }}
}

func absentRelease(f *fixture) absence {
	return awayRelease(f, facts.Release{Availability: facts.Missing}, nil)
}

func awayRelease(f *fixture, away facts.Release, err error) absence {
	there := f.releases.release
	away.CheckedAt = there.CheckedAt
	return absence{f, func() { f.releases.release, f.releases.err = away, err }, func() { f.releases.release, f.releases.err = there, nil }}
}

func absentImage(t *testing.T) absence {
	t.Helper()
	return absentRelease(newFixture(t))
}

func refusedImage(t *testing.T) absence {
	t.Helper()
	return awayRelease(newFixture(t), facts.Release{Availability: facts.Unsupported, Content: facts.ContentUnverified, NotServed: true}, nil)
}

func unpullableImage(t *testing.T) absence {
	t.Helper()
	return awayRelease(newFixture(t), otherContent("the pinned content can no longer be pulled from the registry"), nil)
}

// otherContent is a tag that moved on, with what of the pinned content is gone.
func otherContent(gone string) facts.Release {
	return facts.Release{Availability: facts.Available, Content: facts.ContentDiffers, ServedDigest: "sha256:" + strings.Repeat("c", 64), Gone: gone, TagsListed: true}
}

func absentOfficialImage(t *testing.T) absence {
	t.Helper()
	f := newFixture(t)
	f.gitHub.pulls[0].Title = "Update golang to v1.2.4"
	for commit, image := range map[string]string{"fork": webImage("1.2.3", "a"), head: webImage("1.2.4", "b")} {
		f.gitHub.contents[commit+" deploy/values.yaml"] = strings.Replace(image, "registry.example/web", "golang", 1)
	}
	return absentRelease(f)
}

func absentModule(t *testing.T) absence {
	t.Helper()
	f, _ := withModules(t, modulePolicy)
	return absentRelease(f)
}

func absentPackage(t *testing.T) absence {
	t.Helper()
	return awayPackage(t, func(index *pypitest.Index, there bool) {
		status := http.StatusNotFound
		if there {
			status = 0
		}
		index.Answer(globPage, status, "")
	})
}

func packageWithoutFiles(t *testing.T) absence {
	t.Helper()
	return awayPackage(t, publishGlob(nil))
}

func packageWithoutAWheel(t *testing.T) absence {
	t.Helper()
	return awayPackage(t, publishGlob(globAt("3.4.1", globUploaded).Files[:1]))
}

// publishGlob has the index state only some files while the package is away.
func publishGlob(away []pypitest.File) func(*pypitest.Index, bool) {
	return func(index *pypitest.Index, there bool) {
		files := away
		if there {
			files = globAt("3.4.1", globUploaded).Files
		}
		index.Publish(lockedGlob, "3.4.1", pypitest.Release{Files: files})
	}
}

func awayPackage(t *testing.T, set func(index *pypitest.Index, there bool)) absence {
	t.Helper()
	f, index := withLock(t, lockPolicy)
	turn := func(there bool) func() {
		return func() { set(index, there); f.askIndex(index) }
	}
	return absence{f, turn(false), turn(true)}
}

func absentTool(t *testing.T) absence {
	t.Helper()
	f, host := newToolFixture(t)
	releases := host.releases
	return absence{f, func() { host.releases = nil; f.ask(host) }, func() { host.releases = releases; f.ask(host) }}
}

func hiddenTool(t *testing.T) absence {
	t.Helper()
	f, host := newToolFixture(t)
	return absence{f, func() { host.away = true; f.ask(host) }, func() { host.away = false; f.ask(host) }}
}

func untaggedTool(t *testing.T) absence {
	t.Helper()
	f, host := newToolFixture(t)
	noCommit := fmt.Errorf("read tag: %w: it points to a %q", github.ErrIncomplete, "tree")
	return absence{f, func() { host.noCommit = noCommit; f.ask(host) }, func() { host.noCommit = nil; f.ask(host) }}
}

// TestAVersionThatWasGoneSoaksFromItsReturn sees a version serve the pinned
// content, then not at all for most of a soak, and then again.
func TestAVersionThatWasGoneSoaksFromItsReturn(t *testing.T) {
	t.Parallel()

	const (
		day      = 24 * time.Hour
		returned = "gone for a time, nothing before " + time.DateOnly + " counts"
		noted    = "after it had served the pinned content, the registry did not have this version or could not serve that content for a time; nothing before "
	)
	for name, test := range map[string]struct {
		version func(*testing.T) absence
		pinned  time.Duration
		atFirst string
		away    policy.Code
	}{
		"action":                                                      {absentAction, 0, "soaking verdict-missing", policy.ReleaseMissing},
		"action that the bot pinned before":                           {absentAction, 10 * day, "verdict-missing", policy.ReleaseMissing},
		"action that the bot pinned in between":                       {absentAction, 4 * day, "soaking verdict-missing", policy.ReleaseMissing},
		"official image that its registry dates":                      {absentOfficialImage, 0, "verdict-missing", policy.ReleaseMissing},
		"official image that the bot pinned before":                   {absentOfficialImage, 10 * day, "verdict-missing", policy.ReleaseMissing},
		"image of another registry":                                   {absentImage, 0, "soaking verdict-missing", policy.ReleaseMissing},
		"image that the bot pinned before":                            {absentImage, 10 * day, "verdict-missing", policy.ReleaseMissing},
		"image that its registry refused":                             {refusedImage, 0, "soaking verdict-missing", policy.ContentUnverified},
		"refused image that the bot pinned before":                    {refusedImage, 10 * day, "verdict-missing", policy.ContentUnverified},
		"image whose content could not be pulled under a moved tag":   {unpullableImage, 0, "soaking verdict-missing", policy.ContentGone},
		"image the bot pinned before that could not be pulled either": {unpullableImage, 10 * day, "verdict-missing", policy.ContentGone},
		"module":                                 {absentModule, 0, "soaking verdict-missing", policy.ReleaseMissing},
		"package":                                {absentPackage, 0, "verdict-missing", policy.ReleaseMissing},
		"package version without any file":       {packageWithoutFiles, 0, "verdict-missing", policy.ContentMismatch},
		"package of which a named file was gone": {packageWithoutAWheel, 0, "verdict-missing", policy.ContentMismatch},
		"tool version":                           {absentTool, 0, "soaking verdict-missing", policy.ReleaseMissing},
		"tool version whose repository was not public": {hiddenTool, 0, "soaking verdict-missing", policy.ContentUnverified},
		"tool version whose tag named no commit":       {untaggedTool, 0, "soaking verdict-missing", policy.RegistryUnreachable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			started := time.Now()
			version := test.version(t)
			if test.pinned != 0 {
				version.gitHub.pushes[0].At = started.Add(-test.pinned)
			}
			if got := version.poll(t); got.codes != test.atFirst {
				t.Fatalf("at first: %+v, want %s", got, test.atFirst)
			}
			version.aged(t, day)
			version.gone()
			for range 2 {
				if got := version.poll(t); !strings.Contains(got.codes, string(test.away)) || got.codeOutcome == policy.Merge {
					t.Fatalf("while it is gone: %+v", got)
				}
				version.aged(t, 3*day)
			}
			version.back()
			if got := version.poll(t); got.codeOutcome != policy.Hold || got.codes != "soaking verdict-missing" {
				t.Fatalf("when it is back: %+v, want a soak that starts again", got)
			}
			soaking := version.details(t, policy.Soaking)
			if len(soaking) != 1 {
				t.Fatalf("soaking = %q", soaking)
			}
			_, text, _ := strings.Cut(soaking[0], " until ")
			until, err := time.Parse(time.RFC3339, text)
			if from := until.Add(-7 * day); err != nil || from.Before(started.Add(-time.Minute)) || from.After(time.Now().Add(time.Minute)) {
				t.Errorf("soaking = %q, want a soak from the return after %v, %v", soaking, started, err)
			}
			comment := version.gitHub.comments[101]
			if !strings.Contains(comment, time.Now().UTC().Format(returned)) && !strings.Contains(comment, started.UTC().Format(returned)) {
				t.Errorf("the comment does not say when the version was back:\n%s", comment)
			}
			if !strings.Contains(comment, noted) || strings.Contains(comment, "its registry received it") {
				t.Errorf("the comment has no note about the return, or dates the version by its registry:\n%s", comment)
			}
			version.aged(t, 7*day)
			version.back()
			if got := version.poll(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
				t.Errorf("a soak after it was back: %+v", got)
			}
		})
	}
}

// TestAPackageThatWasMissingAtFirstSoaksFromItsFirstSighting has pypi.org not
// know a version until peephole asked twice. The upload time is long before.
func TestAPackageThatWasMissingAtFirstSoaksFromItsFirstSighting(t *testing.T) {
	t.Parallel()

	version := absentPackage(t)
	version.gone()
	for range 2 {
		if got := version.poll(t); !strings.Contains(got.codes, string(policy.ReleaseMissing)) || got.codeOutcome == policy.Merge {
			t.Fatalf("while it is missing: %+v", got)
		}
		version.aged(t, day)
	}
	version.back()
	if got := version.poll(t); got.codeOutcome != policy.Hold || got.codes != "soaking verdict-missing" {
		t.Fatalf("when it is there: %+v, want a soak that starts now", got)
	}
	if comment := version.gitHub.comments[101]; !strings.Contains(comment, "the registry did not have this version when peephole first asked for it; nothing before ") {
		t.Errorf("the comment does not say why the soak starts now:\n%s", comment)
	}
	version.aged(t, 7*day)
	version.back()
	if got := version.poll(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
		t.Errorf("a soak after it was there: %+v", got)
	}
}

// TestAnImageWhoseRegistryFailedKeepsItsSoak sees an image serve the pinned
// content, then for most of a soak a registry that does not answer, and then
// the content again. A failure says nothing about the version, and an honest
// outage must not restart the soak of everything on that registry.
func TestAnImageWhoseRegistryFailedKeepsItsSoak(t *testing.T) {
	t.Parallel()

	version := awayRelease(newFixture(t), facts.Release{Availability: facts.Unreachable, Content: facts.ContentUnverified}, errDown)
	if got := version.poll(t); got.codes != "soaking verdict-missing" {
		t.Fatalf("at first: %+v", got)
	}
	version.aged(t, day)
	version.gone()
	for range 2 {
		if got := version.poll(t); !strings.Contains(got.codes, string(policy.RegistryUnreachable)) || got.codeOutcome == policy.Merge {
			t.Fatalf("while it is out of reach: %+v", got)
		}
		version.aged(t, 3*day)
	}
	version.back()
	if got := version.poll(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
		t.Errorf("when it is back: %+v, want the soak from the first sighting", got)
	}
}

// TestAnImageThatWasGoneSinceItsDatesSoaksFromTheSighting has a push of the
// bot and, for an official image, a date of the registry from before
// peephole's first sighting, with another answer in between.
func TestAnImageThatWasGoneSinceItsDatesSoaksFromTheSighting(t *testing.T) {
	t.Parallel()

	const (
		held   = "soaking verdict-missing"
		merges = "verdict-missing"
	)
	missing := facts.Release{Availability: facts.Missing, Content: facts.ContentUnverified}
	refused := facts.Release{Availability: facts.Unsupported, Content: facts.ContentUnverified, NotServed: true}
	unpullable := otherContent("the pinned content can no longer be pulled from the registry")
	for name, test := range map[string]struct {
		version          func(*testing.T) absence
		away             facts.Release
		pushed, received time.Duration
		want             string
	}{
		"missing after the push":                  {absentImage, missing, 10 * day, 30 * day, held},
		"missing before the push":                 {absentImage, missing, day, 30 * day, held},
		"refused after the push":                  {absentImage, refused, 10 * day, 30 * day, held},
		"not to be pulled after the push":         {absentImage, unpullable, 10 * day, 30 * day, held},
		"another digest after the push":           {absentImage, otherContent(""), 10 * day, 30 * day, merges},
		"official, missing after its date":        {absentOfficialImage, missing, day, 30 * day, held},
		"official, refused after its date":        {absentOfficialImage, refused, day, 30 * day, held},
		"official, another digest after its date": {absentOfficialImage, otherContent(""), day, 30 * day, merges},
		"official, missing before its date":       {absentOfficialImage, missing, day, 8 * day, merges},
		"official, missing after the push only":   {absentOfficialImage, missing, 10 * day, 8 * day, merges},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			const answered = 9 * day
			version := test.version(t)
			version.gitHub.pushes[0].At = time.Now().Add(-test.pushed)
			received := time.Now().Add(-test.received)
			served := version.releases.release
			served.PublishedAt = &received
			version.releases.release = test.away
			version.releases.release.CheckedAt = served.CheckedAt
			if got := version.poll(t); got.codeOutcome == policy.Merge {
				t.Fatalf("without the pinned content: %+v", got)
			}
			version.aged(t, answered)
			version.releases.release = served
			if got := version.poll(t); got.codes != test.want {
				t.Errorf("with the pinned content: %+v, want %s", got, test.want)
			}
		})
	}
}

// TestAPinnedDigestUnderATagThatMovedOn follows the pinned digest while its
// tag stays on other content. That it can be pulled again is the only return
// there is.
func TestAPinnedDigestUnderATagThatMovedOn(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		during func(*tagStory)
		after  func(*tagStory)
		away   string
		back   string
	}{
		"deleted and pushed again": {
			func(s *tagStory) { s.DeleteContent(s.pinned) }, func(s *tagStory) { s.Push(newBuild) }, "content-gone", "soaking verdict-missing",
		},
		"there all the time": {func(*tagStory) {}, func(*tagStory) {}, "", "verdict-missing"},
		"registry that failed for it": {
			func(s *tagStory) { s.Fail(s.pinned, http.StatusBadGateway) }, func(s *tagStory) { s.Fail(s.pinned, 0) }, "registry-unreachable", "verdict-missing",
		},
		"registry that refused it": {
			func(s *tagStory) { s.Fail(s.pinned, http.StatusForbidden) }, func(s *tagStory) { s.Fail(s.pinned, 0) }, "content-unverified", "verdict-missing",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			story := newTagStory(t)
			story.watch(2 * day)
			story.Push(nextBuild, webTag)
			test.during(story)
			for range 2 {
				if got := story.poll(); !strings.Contains(got.codes, test.away) || got.codeOutcome == policy.Merge {
					t.Fatalf("under the moved tag: %+v, want %s", got, test.away)
				}
				story.wait(2 * day)
			}
			story.wait(2 * day)
			test.after(story)
			if got := story.poll(); got.codes != test.back {
				t.Fatalf("when it can be pulled: %+v, want %s", got, test.back)
			}
			story.wait(6 * day)
			if got := story.poll(); got.codes != test.back {
				t.Errorf("six days later: %+v, want %s", got, test.back)
			}
			story.wait(day)
			if got := story.poll(); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
				t.Errorf("a soak later: %+v", got)
			}
			var sightings int
			if err := story.pool.QueryRow(t.Context(), `SELECT count(*) FROM soak_ledger WHERE content = $1 AND last_seen_at > now() - interval '12 days'`, story.pinned).Scan(&sightings); err != nil || sightings != 0 {
				t.Errorf("a pull by digest counts as a sighting of the tag: %d, %v", sightings, err)
			}
		})
	}
}

// TestATagThatIsBackBeforeAPlatform moves the tag of an image back to the
// pinned digest while the manifest of one of its platforms is still deleted.
func TestATagThatIsBackBeforeAPlatform(t *testing.T) {
	t.Parallel()

	for name, seenBefore := range map[string]bool{"seen before the gap": true, "first seen after it": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			const platform = "linux/arm64"
			story := newTagStory(t)
			index, platforms := story.PushIndex("pinned", webTag, "linux/amd64", platform)
			story.pin(registrytest.Host+"/acme/web", story.Push(oldBuild), index)
			if seenBefore {
				story.watch(day)
			}
			story.Push(nextBuild, webTag)
			story.DeleteContent(platforms[platform])
			story.watch(day)
			story.PushIndex("pinned", webTag, "linux/amd64", platform)
			story.DeleteContent(platforms[platform])
			for range 2 {
				if got := story.poll(); got.codeOutcome != policy.Hold || got.codes != "content-gone soaking verdict-missing" {
					t.Fatalf("without the platform: %+v", got)
				}
				story.wait(5 * day)
			}
			story.Fail(platforms[platform], http.StatusBadGateway)
			if got := story.poll(); !strings.Contains(got.codes, "registry-unreachable") {
				t.Fatalf("a platform that is not answered for: %+v", got)
			}
			story.wait(day)
			story.Fail(platforms[platform], 0)
			story.PushIndex("pinned", webTag, "linux/amd64", platform)
			if got := story.poll(); got.codes != "soaking verdict-missing" {
				t.Fatalf("with the platform: %+v", got)
			}
			story.wait(6 * day)
			if got := story.poll(); got.codes != "soaking verdict-missing" {
				t.Errorf("six days later: %+v", got)
			}
			story.wait(day)
			if got := story.poll(); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
				t.Errorf("a soak later: %+v", got)
			}
		})
	}
}

// TestAnIncompleteLookupSaysNothingAboutThePinnedContent has a gap on record
// and then lookups that do not get every answer they ask for. The list of tags
// is no answer about the content.
func TestAnIncompleteLookupSaysNothingAboutThePinnedContent(t *testing.T) {
	t.Parallel()

	type answer struct {
		status    int
		reference func(*tagStory) string
		returns   int
	}
	pinned := func(s *tagStory) string { return s.pinned }
	for name, test := range map[string]answer{
		"the digest fails":      {http.StatusBadGateway, pinned, 0},
		"the digest is refused": {http.StatusForbidden, pinned, 0},
		"access is refused":     {http.StatusUnauthorized, pinned, 0},
		"only the list fails":   {http.StatusBadGateway, func(*tagStory) string { return registrytest.TagsPath }, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			story := newTagStory(t)
			gaps := func() (count, returned int) {
				t.Helper()
				if err := story.pool.QueryRow(t.Context(), `SELECT count(*), count(returned_at) FROM soak_ledger_gone`).Scan(&count, &returned); err != nil {
					t.Fatal(err)
				}
				return count, returned
			}
			story.watch(2 * day)
			story.Push(nextBuild, webTag)
			story.Fail(test.reference(story), test.status)
			story.poll()
			if count, _ := gaps(); count != 0 {
				t.Errorf("%d gaps recorded by an incomplete lookup", count)
			}
			story.Fail(test.reference(story), 0)
			story.DeleteContent(story.pinned)
			story.wait(day)
			story.poll()
			story.Push(newBuild)
			story.Fail(test.reference(story), test.status)
			story.wait(day)
			story.poll()
			if count, returned := gaps(); count != 1 || returned != test.returns {
				t.Errorf("%d gaps and %d returns, want a gap and %d", count, returned, test.returns)
			}
		})
	}
}

// TestOnlyAnAvailableVersionTellsAboutThePinnedContent has what a lookup knew
// before it failed.
func TestOnlyAnAvailableVersionTellsAboutThePinnedContent(t *testing.T) {
	t.Parallel()

	for _, availability := range []facts.Availability{facts.Unreachable, facts.Unsupported, facts.Available} {
		f := newFixture(t)
		f.releases.release = otherContent("the pinned content can no longer be pulled from the registry")
		f.releases.release.Availability = availability
		f.poll(t)
		var gaps int
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM soak_ledger_gone`).Scan(&gaps); err != nil || (gaps == 1) != (availability == facts.Available) {
			t.Errorf("%s: %d gaps, %v", availability, gaps, err)
		}
	}
}

// TestADigestThatStaysGoneIsLoggedOnce polls while nothing changes.
func TestADigestThatStaysGoneIsLoggedOnce(t *testing.T) {
	t.Parallel()

	story := newTagStory(t)
	story.watch(2 * day)
	story.Push(nextBuild, webTag)
	story.DeleteContent(story.pinned)
	story.poll()
	before, updated := len(story.decisions(t)), story.gitHub.updated
	for range 3 {
		story.poll()
	}
	if got := len(story.decisions(t)); got != before || story.gitHub.updated != updated {
		t.Errorf("%d decisions and %d changes of the comment, want %d and %d", got, story.gitHub.updated, before, updated)
	}
}

// TestAnAnswerOlderThanTheGapIsHeld has a remembered answer with the pinned
// content and a newer one, of another replica, that it could not be pulled.
func TestAnAnswerOlderThanTheGapIsHeld(t *testing.T) {
	t.Parallel()

	for name, content := range map[string]facts.ContentState{"under its tag": facts.ContentMatches, "under a moved tag": facts.ContentDiffers} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			f.gitHub.pushes[0].At = time.Now().Add(-20 * day)
			f.poll(t)
			f.aged(t, 2*day)
			f.poll(t)
			f.aged(t, 10*day)
			if content == facts.ContentDiffers {
				f.releases.release = otherContent("")
			}
			f.releases.release.CheckedAt = time.Now().Add(-20 * time.Minute)
			pinned := "sha256:" + strings.Repeat("b", 64)
			if got := f.poll(t); got.codeOutcome != policy.Merge {
				t.Fatalf("without a gap: %+v", got)
			}
			update := facts.Update{Datasource: facts.Container, Package: "registry.example/web", NewVersion: "1.2.4", NewDigest: pinned}
			if err := f.database.Observe(t.Context(), update, facts.Observation{Digest: "sha256:" + strings.Repeat("c", 64), Unpullable: pinned, Age: 5 * time.Minute}); err != nil {
				t.Fatal(err)
			}
			if got := f.poll(t); got.codeOutcome != policy.Hold || got.codes != "soaking verdict-missing" {
				t.Errorf("with a newer answer without the content: %+v, want a hold", got)
			}
		})
	}
}

// TestAnActionOnAnotherCommitInBetweenNeedsAPerson moves the tag of an action
// that was seen on the pinned commit to another one and back.
func TestAnActionOnAnotherCommitInBetweenNeedsAPerson(t *testing.T) {
	t.Parallel()

	const day = 24 * time.Hour
	f, host := newActionFixture(t)
	point := func(commit string) {
		host.tags["v1.2.4"] = commit
		f.options.Releases = upstream.New(nil, "", time.Now).WithActions(host)
	}
	f.poll(t)
	f.aged(t, day)
	point(otherCommit)
	if got := f.poll(t); got.codes != "content-mismatch soaking tag-moved verdict-missing" {
		t.Fatalf("on another commit: %+v", got)
	}
	f.aged(t, 6*day)
	point(newCommit)
	for _, later := range []time.Duration{0, 8 * day} {
		f.aged(t, later)
		point(newCommit)
		if got := f.poll(t); got.codeOutcome != policy.NeedsPerson || got.codes != "tag-moved verdict-missing" {
			t.Errorf("back on the pinned commit, %v later: %+v", later, got)
		}
	}
}
