package controller_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/upstream"
	"github.com/sharpintelligence/peephole/internal/upstream/registrytest"
)

const (
	day       = 24 * time.Hour
	webTag    = "1.2.4"
	oldBuild  = `{"layers":["old"]}`
	newBuild  = `{"layers":["pinned"]}`
	nextBuild = `{"layers":["next"]}`
)

// tagStory follows one pull request while time passes and its tag moves.
type tagStory struct {
	*fixture
	*registrytest.Registry
	t      *testing.T
	passed time.Duration
	pinned string
}

func newTagStory(t *testing.T) *tagStory {
	t.Helper()
	story := &tagStory{t: t, fixture: newFixture(t), Registry: registrytest.New(t, "acme/web")}
	clock := func() time.Time { return time.Now().Add(story.passed) }
	story.options.Releases = upstream.New(story.Client(), upstream.DockerHub, clock)
	story.pin(registrytest.Host+"/acme/web", story.Push(oldBuild), story.Push(newBuild, webTag))
	return story
}

func (s *tagStory) pin(image, old, pinned string) {
	s.pinned = pinned
	s.gitHub.contents = map[string]string{
		"fork deploy/values.yaml":    "image: " + image + ":1.2.3@" + old + "\n",
		head + " deploy/values.yaml": "image: " + image + ":" + webTag + "@" + pinned + "\n",
	}
}

func (s *tagStory) poll() logged {
	s.t.Helper()
	if err := controller.New(s.options).Poll(s.t.Context()); err != nil {
		s.t.Fatal(err)
	}
	return s.latest(s.t)
}

// wait lets time pass: remembered answers expire and everything in the ledger gets older.
func (s *tagStory) wait(duration time.Duration) {
	s.t.Helper()
	s.passed += duration
	s.aged(s.t, duration)
	for _, statement := range []string{`UPDATE listed_lines SET listed_at = listed_at - $1::interval`, `UPDATE listed_tags SET absent_at = absent_at - $1::interval, first_seen_at = first_seen_at - $1::interval`} {
		if _, err := s.pool.Exec(s.t.Context(), statement, duration); err != nil {
			s.t.Fatal(err)
		}
	}
}

// watch looks at the pull request now and again after a while, and lets that answer expire.
func (s *tagStory) watch(duration time.Duration) {
	s.t.Helper()
	s.poll()
	s.wait(duration)
	s.poll()
	s.wait(upstream.PollAnswerAge)
}

func TestDecisionsAboutTagsThatMove(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		happens func(story *tagStory)
		outcome policy.Outcome
		codes   string
	}{
		"soaked while the tag moved": {func(story *tagStory) {
			story.watch(3 * day)
			story.Push(nextBuild, webTag)
			story.poll()
			story.wait(5 * day)
		}, policy.Merge, "verdict-missing"},
		"tag moved more than once": {func(story *tagStory) {
			story.poll()
			for _, build := range []string{`{"layers":["second"]}`, nextBuild} {
				story.watch(4 * day)
				story.Push(build, webTag)
			}
		}, policy.Merge, "verdict-missing"},
		"newer release from the start": {func(story *tagStory) {
			story.Push(nextBuild, "1.2.5", "1.3.0")
			story.poll()
			story.wait(8 * day)
		}, policy.Hold, "newer-release verdict-missing"},
		"newer release that is there for one soak": {func(story *tagStory) {
			story.watch(3 * day)
			story.Push(nextBuild, "1.2.5")
			story.poll()
			story.wait(10 * day)
		}, policy.Merge, "verdict-missing"},
		"newer release that has not soaked": {func(story *tagStory) {
			story.watch(3 * day)
			story.Push(nextBuild, "1.2.5")
			story.poll()
			story.wait(5 * day)
		}, policy.Merge, "verdict-missing"},
		"newer release that has soaked": {func(story *tagStory) {
			story.watch(3 * day)
			story.Push(nextBuild, "1.2.5")
			story.poll()
			story.wait(14 * day)
		}, policy.Hold, "newer-release verdict-missing"},
		"tags not listed": {func(story *tagStory) {
			story.watch(8 * day)
			story.Fail(registrytest.TagsPath, http.StatusForbidden)
		}, policy.Hold, "tags-unlisted verdict-missing"},
		"soak not over when the tag moved": {func(story *tagStory) {
			story.watch(3 * day)
			story.Push(nextBuild, webTag)
		}, policy.Hold, "soaking verdict-missing"},
		"never seen under the tag": {func(story *tagStory) {
			story.pin(registrytest.Host+"/acme/web", story.Push(oldBuild), "sha256:"+strings.Repeat("f", 64))
			story.poll()
			story.wait(8 * day)
		}, policy.NeedsPerson, "content-gone content-mismatch soaking verdict-missing"},
		"first seen after the move": {func(story *tagStory) {
			story.Push(nextBuild, webTag)
			story.poll()
			story.wait(8 * day)
		}, policy.NeedsPerson, "content-mismatch soaking verdict-missing"},
		"seen under another tag only": {func(story *tagStory) {
			story.poll()
			story.Push(nextBuild, "1.2.5")
			story.gitHub.contents[head+" deploy/values.yaml"] = strings.ReplaceAll(story.gitHub.contents[head+" deploy/values.yaml"], webTag, "1.2.5")
			story.gitHub.comparison.MergeBase, story.gitHub.pulls[0].Title = "elsewhere", "Update web to v1.2.5"
			story.gitHub.contents["elsewhere deploy/values.yaml"] = story.gitHub.contents["fork deploy/values.yaml"]
			story.wait(8 * day)
		}, policy.NeedsPerson, "content-mismatch soaking verdict-missing"},
		"tag deleted": {func(story *tagStory) {
			story.watch(8 * day)
			story.DeleteTag(webTag)
		}, policy.Hold, "release-missing soaking verdict-missing"},
		"digest gone": {func(story *tagStory) {
			story.watch(8 * day)
			story.Push(nextBuild, webTag)
			story.DeleteContent(story.pinned)
		}, policy.Hold, "content-gone soaking verdict-missing"},
		"tag moved back": {func(story *tagStory) {
			story.Push(nextBuild, webTag)
			story.watch(2 * day)
			story.Push(newBuild, webTag)
			story.watch(8 * day)
			story.Push(nextBuild, webTag)
		}, policy.Hold, "tag-went-back verdict-missing"},
		"tag moved back and on again": {func(story *tagStory) {
			story.Push(nextBuild, webTag)
			story.watch(2 * day)
			story.Push(newBuild, webTag)
			story.watch(4 * day)
			story.Push(nextBuild, webTag)
			story.watch(4 * day)
			story.Push(`{"layers":["corrected"]}`, webTag)
		}, policy.Hold, "tag-went-back verdict-missing"},
		"tag moved back to what the update replaces": {func(story *tagStory) {
			story.watch(8 * day)
			story.Push(oldBuild, webTag)
		}, policy.Hold, "tag-went-back verdict-missing"},
		"tag back on the pinned content": {func(story *tagStory) {
			story.watch(4 * day)
			story.Push(nextBuild, webTag)
			story.watch(4 * day)
			story.Push(newBuild, webTag)
		}, policy.Merge, "verdict-missing"},
		"replaced within hours": {func(story *tagStory) {
			story.poll()
			story.wait(5 * time.Hour)
			story.Push(nextBuild, webTag)
			story.poll()
			story.wait(8 * day)
		}, policy.NeedsPerson, "quickly-replaced verdict-missing"},
		"replaced while nobody looked": {func(story *tagStory) {
			story.poll()
			story.wait(8 * day)
			story.Push(nextBuild, webTag)
		}, policy.NeedsPerson, "quickly-replaced verdict-missing"},
		"replaced while the registry did not answer": {func(story *tagStory) {
			story.watch(time.Hour)
			story.Fail("", http.StatusBadGateway)
			story.watch(day)
			story.Push(nextBuild, webTag)
			story.Fail("", 0)
			story.watch(8 * day)
		}, policy.NeedsPerson, "quickly-replaced verdict-missing"},
		"replaced quickly and back for a while": {func(story *tagStory) {
			story.poll()
			story.wait(5 * time.Hour)
			story.Push(nextBuild, webTag)
			story.watch(2 * day)
			story.Push(newBuild, webTag)
			story.watch(6 * day)
			story.Push(nextBuild, webTag)
		}, policy.NeedsPerson, "quickly-replaced verdict-missing"},
		"tag deleted, then pushed again": {func(story *tagStory) {
			story.watch(2 * day)
			story.DeleteTag(webTag)
			story.watch(day)
			story.Push(nextBuild, webTag)
			story.watch(8 * day)
		}, policy.NeedsPerson, "tag-was-missing verdict-missing"},
		"tag missing for a moment a soak ago": {func(story *tagStory) {
			story.watch(2 * day)
			story.DeleteTag(webTag)
			story.watch(time.Hour)
			story.Push(newBuild, webTag)
			story.watch(7 * day)
			story.Push(nextBuild, webTag)
		}, policy.Merge, "verdict-missing"},
		"tag missing for a moment since": {func(story *tagStory) {
			story.watch(2 * day)
			story.DeleteTag(webTag)
			story.watch(time.Hour)
			story.Push(newBuild, webTag)
			story.watch(6 * day)
			story.Push(nextBuild, webTag)
		}, policy.Hold, "soaking verdict-missing"},
		"tag missing for most of the soak": {func(story *tagStory) {
			story.watch(day)
			story.DeleteTag(webTag)
			story.watch(6 * day)
			story.Push(newBuild, webTag)
		}, policy.Hold, "soaking verdict-missing"},
		"tag missing, then back for a soak": {func(story *tagStory) {
			story.watch(day)
			story.DeleteTag(webTag)
			story.watch(6 * day)
			story.Push(newBuild, webTag)
			story.watch(7 * day)
		}, policy.Merge, "verdict-missing"},
		"tag on a rebuild and back": {func(story *tagStory) {
			story.watch(2 * day)
			story.Push(nextBuild, webTag)
			story.watch(day)
			story.Push(newBuild, webTag)
			story.watch(4 * day)
		}, policy.Merge, "verdict-missing"},
		"tag missing before the first build": {func(story *tagStory) {
			story.DeleteTag(webTag)
			story.watch(2 * day)
			story.Push(newBuild, webTag)
			story.watch(8 * day)
			story.Push(nextBuild, webTag)
		}, policy.Merge, "verdict-missing"},
		"one of several platforms gone": {func(story *tagStory) {
			index, platforms := story.PushIndex("pinned", webTag, "linux/amd64", "linux/arm64")
			story.pin(registrytest.Host+"/acme/web", story.Push(oldBuild), index)
			story.watch(8 * day)
			story.Push(nextBuild, webTag)
			story.DeleteContent(platforms["linux/arm64"])
		}, policy.Hold, "content-gone soaking verdict-missing"},
		"several platforms": {func(story *tagStory) {
			index, _ := story.PushIndex("pinned", webTag, "linux/amd64", "linux/arm64")
			story.pin(registrytest.Host+"/acme/web", story.Push(oldBuild), index)
			story.watch(8 * day)
			story.PushIndex("next", webTag, "linux/amd64", "linux/arm64")
		}, policy.Merge, "verdict-missing"},
		"registry does not answer": {func(story *tagStory) {
			story.watch(8 * day)
			story.Push(nextBuild, webTag)
			story.Fail("", http.StatusBadGateway)
		}, policy.Hold, "registry-unreachable soaking verdict-missing"},
		"registry refuses to say whether the digest is left": {func(story *tagStory) {
			story.watch(8 * day)
			story.Push(nextBuild, webTag)
			story.Fail(story.pinned, http.StatusForbidden)
		}, policy.NeedsPerson, "content-unverified soaking verdict-missing"},
		"registry answers again": {func(story *tagStory) {
			story.watch(8 * day)
			story.Push(nextBuild, webTag)
			story.Fail("", http.StatusBadGateway)
			story.poll()
			story.Fail("", 0)
		}, policy.Merge, "verdict-missing"},
		"names spelled differently": {func(story *tagStory) {
			story.watch(8 * day)
			story.Push(nextBuild, webTag)
			story.pin("Example.COM/acme/web", story.Push(oldBuild), story.pinned)
		}, policy.Merge, "verdict-missing"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			story := newTagStory(t)
			test.happens(story)
			if got := story.poll(); got.codeOutcome != test.outcome || got.codes != test.codes {
				t.Errorf("decision = %+v, want %s because of %s", got, test.outcome, test.codes)
			}
		})
	}
}

// TestAMoveIsRecordedWhenTheRegistryFailsHalfway lets the registry answer
// about the tag and then fail. The move must date from that answer.
func TestAMoveIsRecordedWhenTheRegistryFailsHalfway(t *testing.T) {
	t.Parallel()

	story := newTagStory(t)
	story.poll()
	story.wait(5 * time.Hour)
	story.Push(nextBuild, webTag)
	story.Fail(story.pinned, http.StatusBadGateway)
	if got := story.poll(); !strings.Contains(got.codes, "registry-unreachable") {
		t.Fatalf("decision = %+v", got)
	}
	story.wait(8 * day)
	story.Fail(story.pinned, 0)
	if got := story.poll(); got.codes != "quickly-replaced verdict-missing" {
		t.Errorf("decision = %+v, want the move dated from the first answer", got)
	}
}

// TestARememberedAnswerKeepsItsTime makes the same answer count for two polls.
func TestARememberedAnswerKeepsItsTime(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		answered time.Duration
		want     time.Duration
	}{"twenty minutes ago": {20 * time.Minute, 20 * time.Minute}, "in the future": {-time.Hour, 0}, "never": {100 * 365 * day, upstream.PollAnswerAge}} {
		f := newFixture(t)
		f.releases.release.CheckedAt = time.Now().Add(-test.answered)
		if err := controller.New(f.options).Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		var first time.Time
		if err := f.pool.QueryRow(t.Context(), `SELECT first_seen_at FROM soak_ledger`).Scan(&first); err != nil || (time.Since(first)-test.want).Abs() > time.Minute {
			t.Errorf("%s: first seen at %v, %v", name, first, err)
		}
	}
}

// TestAPushThatRestartedTheSoakCountsAfterAMove pushes the same content again
// after its first sighting. Only the registry's answers about that content carry the date.
func TestAPushThatRestartedTheSoakCountsAfterAMove(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.soaked(t)
	pushed := time.Now().Add(-2 * day)
	f.releases.release.PublishedAt = &pushed
	poll := func() logged {
		t.Helper()
		if err := controller.New(f.options).Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		return f.latest(t)
	}
	if got := poll(); got.codes != "soaking verdict-missing" {
		t.Fatalf("before the move: %+v", got)
	}
	f.releases.release.PublishedAt = nil
	if got := poll(); got.codes != "soaking verdict-missing" {
		t.Errorf("without a date from the registry: %+v", got)
	}
	f.releases.release.Content, f.releases.release.ServedDigest = facts.ContentDiffers, "sha256:next"
	if got := poll(); got.codes != "soaking verdict-missing" {
		t.Errorf("after the move: %+v", got)
	}
}

func TestTheCommentSaysThatTheTagMovedOn(t *testing.T) {
	t.Parallel()

	story := newTagStory(t)
	story.watch(3 * day)
	served := story.Push(nextBuild, webTag)
	story.poll()
	story.wait(5 * day)
	story.poll()
	since := time.Now().Add(-5 * day).UTC().Format(time.DateOnly)
	text := story.gitHub.comments[101]
	if !strings.Contains(text, "The code checks alone say: **safe to merge**") || !strings.Contains(text, "the tag has moved on and no longer serves the pinned content, since "+since) {
		t.Errorf("comment = %s", text)
	}
	var content, digest string
	if err := story.pool.QueryRow(t.Context(), `SELECT facts->'updates'->0->'release'->>'content', facts->'updates'->0->'release'->>'served_digest' FROM decisions ORDER BY id DESC LIMIT 1`).Scan(&content, &digest); err != nil || content != "moved" || digest != served {
		t.Errorf("the log says %s, %s, %v", content, digest, err)
	}
	before := len(story.decisions(t))
	if story.poll(); len(story.decisions(t)) != before {
		t.Error("an unchanged decision about a moved tag was logged again")
	}
}

func TestOnlyAnswersAreRecorded(t *testing.T) {
	t.Parallel()

	story := newTagStory(t)
	contents := func() string {
		t.Helper()
		var found string
		if err := story.pool.QueryRow(t.Context(), `SELECT coalesce(string_agg(content, ' '), '') FROM soak_ledger`).Scan(&found); err != nil {
			t.Fatal(err)
		}
		return found
	}
	story.Fail("", http.StatusBadGateway)
	story.poll()
	if got := contents(); got != "" {
		t.Errorf("recorded without an answer: %s", got)
	}
	story.Fail("", 0)
	story.DeleteTag(webTag)
	story.poll()
	if got := contents(); got != "missing" {
		t.Errorf("recorded for a missing tag: %s", got)
	}
}

// TestADigestThatRunsButWasNeverSeenIsNoted moves from content peephole did
// not see to content it did, which it cannot tell from a step back.
func TestADigestThatRunsButWasNeverSeenIsNoted(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		seen  bool
		notes int
	}{"never seen": {false, 1}, "seen": {true, 0}} {
		story := newTagStory(t)
		rules, err := policy.Parse([]byte(strings.Replace(policyText, "kinds: [patch]", "kinds: [digest]", 1)))
		if err != nil {
			t.Fatal(err)
		}
		story.options.Policy = rules
		if test.seen {
			story.Push(oldBuild, webTag)
			story.poll()
			story.wait(day)
			story.Push(newBuild, webTag)
		}
		story.gitHub.contents["fork deploy/values.yaml"] = strings.ReplaceAll(story.gitHub.contents["fork deploy/values.yaml"], "1.2.3", webTag)
		noted := func(moment string) {
			if got := strings.Count(story.gitHub.comments[101], "never saw this tag serve the digest that runs today"); got != test.notes {
				t.Errorf("%s, %s: %d notes in %s", name, moment, got, story.gitHub.comments[101])
			}
		}
		story.watch(4 * day)
		noted("before the move")
		story.Push(nextBuild, webTag)
		story.watch(4 * day)
		noted("after the move")
		if got := story.latest(t); got.codes != "verdict-missing" {
			t.Errorf("%s: decision = %+v", name, got)
		}
	}
}

func TestTheOperatorCanSayThatATagMoves(t *testing.T) {
	t.Parallel()

	for setting, want := range map[string]string{"": "newer-release not-allowed verdict-missing", registrytest.Host + "/acme/web": "not-allowed verdict-missing"} {
		story := newTagStory(t)
		story.Push(newBuild, "1.5")
		story.Push(nextBuild, "1.6")
		for path, text := range story.gitHub.contents {
			story.gitHub.contents[path] = strings.NewReplacer(":1.2.3@", ":1.4@", ":"+webTag+"@", ":1.5@").Replace(text)
		}
		story.gitHub.pulls[0].Title = "Update web to 1.5"
		rules := *story.options.Policy
		if setting != "" {
			rules.MovingTags = []string{setting}
		}
		story.options.Policy = &rules
		story.poll()
		story.wait(8 * day)
		if got := story.poll(); got.codes != want {
			t.Errorf("%q: codes = %q, want %q", setting, got.codes, want)
		}
	}
}

func TestTheListOfTagsDatesOnlyNewerTags(t *testing.T) {
	t.Parallel()

	watched := newFixture(t)
	asked := time.Now().Add(-time.Minute)
	release := watched.options.Releases.(*fakeReleases).release
	release.CheckedAt, release.TagsListedAt, release.Newer = asked, asked.Add(-4*time.Minute), []facts.NewerTag{{Version: "1.2.5"}}
	watched.options.Releases = &fakeReleases{release: release}
	if err := controller.New(watched.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]time.Time{`SELECT max(last_seen_at) FROM soak_ledger`: asked, `SELECT max(listed_at) FROM listed_lines`: asked.Add(-4 * time.Minute)} {
		var got time.Time
		if err := watched.pool.QueryRow(t.Context(), query).Scan(&got); err != nil || got.Sub(want).Abs() > time.Minute {
			t.Errorf("%s: %v, want %v, %v", query, got, want, err)
		}
	}
}
