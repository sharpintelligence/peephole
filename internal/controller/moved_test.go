package controller_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store"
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
	if _, err := s.pool.Exec(s.t.Context(), `UPDATE soak_ledger SET first_seen_at = first_seen_at - $1::interval, last_seen_at = last_seen_at - $1::interval`, duration); err != nil {
		s.t.Fatal(err)
	}
}

func TestDecisionsAboutTagsThatMove(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		happens func(story *tagStory)
		outcome policy.Outcome
		codes   string
	}{
		"soaked while the tag moved": {func(story *tagStory) {
			story.poll()
			story.wait(3 * day)
			story.Push(nextBuild, webTag)
			story.poll()
			story.wait(5 * day)
		}, policy.Merge, "verdict-missing"},
		"tag moved more than once": {func(story *tagStory) {
			story.poll()
			for _, build := range []string{`{"layers":["second"]}`, nextBuild} {
				story.wait(4 * day)
				story.Push(build, webTag)
				story.poll()
			}
		}, policy.Merge, "verdict-missing"},
		"soak not over when the tag moved": {func(story *tagStory) {
			story.poll()
			story.wait(3 * day)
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
			story.poll()
			story.wait(8 * day)
			story.DeleteTag(webTag)
		}, policy.Hold, "release-missing soaking verdict-missing"},
		"digest gone": {func(story *tagStory) {
			story.poll()
			story.wait(8 * day)
			story.Push(nextBuild, webTag)
			story.DeleteContent(story.pinned)
		}, policy.Hold, "content-gone verdict-missing"},
		"tag moved back": {func(story *tagStory) {
			story.Push(nextBuild, webTag)
			story.poll()
			story.wait(2 * day)
			story.Push(newBuild, webTag)
			story.poll()
			story.wait(8 * day)
			story.Push(nextBuild, webTag)
		}, policy.Hold, "tag-went-back verdict-missing"},
		"tag moved back and on again": {func(story *tagStory) {
			story.Push(nextBuild, webTag)
			story.poll()
			story.wait(2 * day)
			story.Push(newBuild, webTag)
			story.poll()
			story.wait(4 * day)
			story.Push(nextBuild, webTag)
			story.poll()
			story.wait(4 * day)
			story.Push(`{"layers":["corrected"]}`, webTag)
		}, policy.Hold, "tag-went-back verdict-missing"},
		"tag moved back to what the update replaces": {func(story *tagStory) {
			story.poll()
			story.wait(8 * day)
			story.Push(oldBuild, webTag)
		}, policy.Hold, "tag-went-back verdict-missing"},
		"tag back on the pinned content": {func(story *tagStory) {
			story.poll()
			story.wait(4 * day)
			story.Push(nextBuild, webTag)
			story.poll()
			story.wait(4 * day)
			story.Push(newBuild, webTag)
		}, policy.Merge, "verdict-missing"},
		"replaced within hours": {func(story *tagStory) {
			story.poll()
			story.wait(5 * time.Hour)
			story.Push(nextBuild, webTag)
			story.poll()
			story.wait(8 * day)
		}, policy.NeedsPerson, "quickly-replaced verdict-missing"},
		"one of several platforms gone": {func(story *tagStory) {
			index, platforms := story.PushIndex("pinned", webTag, "linux/amd64", "linux/arm64")
			story.pin(registrytest.Host+"/acme/web", story.Push(oldBuild), index)
			story.poll()
			story.wait(8 * day)
			story.Push(nextBuild, webTag)
			story.DeleteContent(platforms["linux/arm64"])
		}, policy.Hold, "content-gone verdict-missing"},
		"several platforms": {func(story *tagStory) {
			index, _ := story.PushIndex("pinned", webTag, "linux/amd64", "linux/arm64")
			story.pin(registrytest.Host+"/acme/web", story.Push(oldBuild), index)
			story.poll()
			story.wait(8 * day)
			story.PushIndex("next", webTag, "linux/amd64", "linux/arm64")
		}, policy.Merge, "verdict-missing"},
		"registry does not answer": {func(story *tagStory) {
			story.poll()
			story.wait(8 * day)
			story.Push(nextBuild, webTag)
			story.Fail("", http.StatusBadGateway)
		}, policy.Hold, "registry-unreachable soaking verdict-missing"},
		"registry refuses to say whether the digest is left": {func(story *tagStory) {
			story.poll()
			story.wait(8 * day)
			story.Push(nextBuild, webTag)
			story.Fail(story.pinned, http.StatusForbidden)
		}, policy.NeedsPerson, "content-unverified soaking verdict-missing"},
		"registry answers again": {func(story *tagStory) {
			story.poll()
			story.wait(8 * day)
			story.Push(nextBuild, webTag)
			story.Fail("", http.StatusBadGateway)
			story.poll()
			story.Fail("", 0)
		}, policy.Merge, "verdict-missing"},
		"names spelled differently": {func(story *tagStory) {
			story.poll()
			story.wait(8 * day)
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

func TestTheCommentSaysThatTheTagMovedOn(t *testing.T) {
	t.Parallel()

	story := newTagStory(t)
	story.poll()
	story.wait(3 * day)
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
	story.Fail("", http.StatusBadGateway)
	story.poll()
	story.Fail("", 0)
	story.DeleteTag(webTag)
	story.poll()
	var rows int
	if err := story.pool.QueryRow(t.Context(), `SELECT count(*) FROM soak_ledger`).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("%d observations without an answer, %v", rows, err)
	}
}

// TestTheNewerContentIsScanned uses the real scan queue and plays the worker.
func TestTheNewerContentIsScanned(t *testing.T) {
	t.Parallel()

	high := advisory.Finding{ID: "CVE-0000-0001", Severity: facts.High, Fix: facts.FixAvailable, Package: "deb:a"}
	for name, test := range map[string]struct {
		pinned, next []advisory.Finding
		outcome      policy.Outcome
		codes        string
	}{
		"newer content is as good": {[]advisory.Finding{high}, []advisory.Finding{high}, policy.Merge, "verdict-missing"},
		"newer content is better":  {[]advisory.Finding{high}, nil, policy.Hold, "successor-better verdict-missing"},
		"newer content is worse":   {nil, []advisory.Finding{high}, policy.Merge, "verdict-missing"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			story := newTagStory(t)
			database := story.scanWithWorkers()
			old := story.Push(oldBuild)
			findings := map[string][]advisory.Finding{old: {high, high}, story.pinned: test.pinned}
			story.poll()
			story.work(database, findings, old+" "+story.pinned)
			story.wait(4 * day)
			for _, build := range []string{`{"layers":["second"]}`, nextBuild} {
				findings[story.Push(build, webTag)] = test.next
				story.poll()
			}
			story.work(database, findings)
			story.wait(4 * day)
			if got := story.poll(); got.codes != "successor-unscanned verdict-missing" {
				t.Errorf("before the comparison: %+v", got)
			}
			story.work(database, findings, story.Push(nextBuild)+" "+story.pinned)
			if got := story.poll(); got.codeOutcome != test.outcome || got.codes != test.codes {
				t.Errorf("decision = %+v, want %s because of %s", got, test.outcome, test.codes)
			}
		})
	}
}

func (s *tagStory) scanWithWorkers() *store.Store {
	s.t.Helper()
	database, isStore := s.options.Store.(*store.Store)
	if !isStore {
		s.t.Fatal("the fixture has no database")
	}
	s.options.Enrichers = []controller.Enricher{&advisory.Enricher{
		Images: &imagescan.Source{Scans: database, Platforms: []string{"linux/amd64"}}, Files: s.gitHub, Logger: s.options.Logger,
		WantsSuccessor: func(repository string, update facts.Update) bool {
			return s.options.Policy.WantsSuccessorScan(repository, update, time.Now())
		},
	}}
	return database
}

// work answers every scan that is due and checks that it compares exactly the wanted pairs.
func (s *tagStory) work(database *store.Store, findings map[string][]advisory.Finding, wanted ...string) {
	s.t.Helper()
	var scanned []string
	for {
		job, found, err := database.ClaimScan(s.t.Context(), time.Minute)
		if err != nil {
			s.t.Fatal(err)
		}
		if !found {
			break
		}
		scanned = append(scanned, job.OldDigest+" "+job.NewDigest)
		packages := []advisory.Package{{Name: "deb:a", Version: "1", Origin: "a"}}
		report := &imagescan.Report{Scanner: "test", DatabaseBuiltAt: time.Now(), Images: []advisory.Image{{
			Platform: "linux/amd64", Old: advisory.Contents{Packages: packages, Findings: findings[job.OldDigest]}, New: advisory.Contents{Packages: packages, Findings: findings[job.NewDigest]},
		}}}
		if stored, err := database.FinishScan(s.t.Context(), imagescan.Result{ID: job.ID, Claim: job.Claim, Target: job.Target, Report: report}); err != nil || !stored {
			s.t.Fatalf("not stored: %v", err)
		}
	}
	if !slices.Equal(scanned, wanted) {
		s.t.Errorf("scanned %v, want %v", scanned, wanted)
	}
}
