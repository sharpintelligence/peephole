package controller_test

import (
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

// leftBehind looks at the same approved action update once more, after its
// repository got these tags.
func leftBehind(t *testing.T, seenBefore bool, tags ...string) (*fixture, logged) {
	t.Helper()
	f, host := newActionFixture(t)
	f.options.Verdicts = verdicts{recommendation: review.Approve}
	release := func() {
		for _, tag := range tags {
			host.tags[tag] = otherCommit
		}
	}
	if seenBefore {
		release()
	}
	f.soaked(t)
	release()
	return f, f.again(t, host)
}

func (f *fixture) again(t *testing.T, host *actionHost) logged {
	t.Helper()
	f.options.Releases = upstream.New(nil, "", time.Now).WithActions(host)
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	return f.latest(t)
}

// TestANewerReleaseOfAnActionHolds and the test after it are a pair: the same
// update, left behind by a release that was always there or that is too young.
func TestANewerReleaseOfAnActionHolds(t *testing.T) {
	t.Parallel()

	f, got := leftBehind(t, true, "v1", "v1.2", "v1.2.5", "v1.2.6", "v1.3.0")
	var detail string
	if err := f.pool.QueryRow(t.Context(), `SELECT coalesce(reasons->0->>'detail', '') FROM decisions ORDER BY id DESC LIMIT 1`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if got.outcome != policy.Hold || got.codes != string(policy.NewerRelease) || !strings.Contains(detail, "acme/tools v1.2.4: the registry also lists v1.2.6,") {
		t.Errorf("decision = %+v: %s", got, detail)
	}
}

func TestANewerReleaseOfAnActionHasToSoakFirst(t *testing.T) {
	t.Parallel()

	f, got := leftBehind(t, false, "v1.2.5", "v1.2.6")
	if got.outcome != policy.Merge || !strings.Contains(f.gitHub.comments[101], "v1.2.6") {
		t.Errorf("decision = %+v, comment %s", got, f.gitHub.comments[101])
	}
	if _, err := f.pool.Exec(t.Context(), `UPDATE listed_tags SET absent_at = absent_at - interval '15 days'`); err != nil {
		t.Fatal(err)
	}
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.latest(t); got.outcome != policy.Hold || got.codes != string(policy.NewerRelease) {
		t.Errorf("after the soak: %+v", got)
	}
}

// TestADatedReleaseOfAnActionHoldsAfterTwoSoaks has a release that was there
// when peephole first looked. Its date on GitHub says how long.
func TestADatedReleaseOfAnActionHoldsAfterTwoSoaks(t *testing.T) {
	t.Parallel()

	for days, want := range map[int]policy.Outcome{10: policy.Merge, 15: policy.Hold} {
		f, host := newActionFixture(t)
		f.options.Verdicts = verdicts{recommendation: review.Approve}
		at := time.Now().AddDate(0, 0, -days)
		host.tags["v1.2.5"] = otherCommit
		host.releases = append(host.releases, github.Release{Tag: "v1.2.5", PublishedAt: &at})
		f.soaked(t)
		if got := f.again(t, host); got.outcome != want {
			t.Errorf("%d days: %+v", days, got)
		}
	}
}

// TestALineIsRememberedForTheNextUpdate has a registry without dates. The
// first update of a line finds a newer release that nobody knows the age of.
// When the bot proposes the next version of the line, peephole knows it.
func TestALineIsRememberedForTheNextUpdate(t *testing.T) {
	t.Parallel()

	story := newTagStory(t)
	if got := story.poll(); got.codes != "soaking verdict-missing" {
		t.Fatalf("at first: %+v", got)
	}
	story.wait(6 * day)
	story.poll()
	story.wait(upstream.PollAnswerAge)
	story.Push(nextBuild, "1.2.5")
	story.Push(`{"layers":["after"]}`, "1.2.6")
	story.poll()
	story.wait(9 * day)
	for path, text := range story.gitHub.contents {
		story.gitHub.contents[path] = strings.NewReplacer(":"+webTag+"@"+story.pinned, ":1.2.5@"+story.Push(nextBuild, "1.2.5")).Replace(text)
	}
	story.gitHub.pulls[0].Title = "Update web to 1.2.5"
	if got := story.poll(); got.codes != "soaking verdict-missing" {
		t.Errorf("the next update of the line: %+v", got)
	}

	unknown := newTagStory(t)
	unknown.Push(nextBuild, "1.2.5")
	if got := unknown.poll(); got.codes != "newer-release soaking verdict-missing" {
		t.Errorf("a newer release that was always there: %+v", got)
	}
}

// TestATagOfTwoNumbersIsHeldOnlyWhileItIsApartFromItsLongerRelease has a
// publisher who pushes 3.10.1 before 3.10 follows, or instead of it.
func TestATagOfTwoNumbersIsHeldOnlyWhileItIsApartFromItsLongerRelease(t *testing.T) {
	t.Parallel()

	story := newTagStory(t)
	story.Push(newBuild, "3.10")
	for path, text := range story.gitHub.contents {
		story.gitHub.contents[path] = strings.NewReplacer(":1.2.3@", ":3.10@", ":"+webTag+"@", ":3.10@").Replace(text)
	}
	story.gitHub.pulls[0].Title = "Update web to 3.10"
	type dates struct {
		first  time.Time
		absent *time.Time
	}
	var seen []dates
	for _, step := range []struct {
		name, longer string
		held         bool
	}{
		{"no longer release", "", false},
		{"a longer release with other content", nextBuild, true},
		{"the same content", newBuild, false},
		{"other content again", nextBuild, true},
	} {
		if step.longer != "" {
			story.Push(step.longer, "3.10.1")
		}
		if got := story.poll(); strings.Contains(got.codes, string(policy.NewerRelease)) != step.held {
			t.Errorf("%s: %+v", step.name, got)
		}
		if step.held {
			var at dates
			if err := story.pool.QueryRow(t.Context(), `SELECT first_seen_at, absent_at FROM listed_tags WHERE tag = '3.10.1'`).Scan(&at.first, &at.absent); err != nil {
				t.Fatal(err)
			}
			seen = append(seen, at)
		}
		story.passed += upstream.PollAnswerAge
	}
	if len(seen) != 2 || !seen[0].first.Equal(seen[1].first) || seen[0].absent != nil || seen[1].absent != nil {
		t.Errorf("what peephole saw of the longer release changed: %+v", seen)
	}
	var detail string
	if err := story.pool.QueryRow(t.Context(), `SELECT reason->>'detail' FROM decisions, jsonb_array_elements(reasons) AS reason WHERE reason->>'code' = $1 ORDER BY id DESC LIMIT 1`, policy.NewerRelease).Scan(&detail); err != nil || !strings.Contains(detail, "3.10 does not serve the content of 3.10.1, so it does not move with it") {
		t.Errorf("detail = %q, %v", detail, err)
	}
}

// TestATagOfTwoNumbersIsHeldBesideLongerTagsThatAreWrittenDifferently has a
// publisher whose tags with a third number have a v in front or a word
// behind, and a higher release that was always there.
func TestATagOfTwoNumbersIsHeldBesideLongerTagsThatAreWrittenDifferently(t *testing.T) {
	t.Parallel()

	for name, longer := range map[string]string{"a v in front": "v3.10.2", "a pre-release": "3.10.2-rc1"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			story := newTagStory(t)
			story.Push(newBuild, "3.10")
			story.Push(nextBuild, longer, "3.11")
			for path, text := range story.gitHub.contents {
				story.gitHub.contents[path] = strings.NewReplacer(":1.2.3@", ":3.10@", ":"+webTag+"@", ":3.10@").Replace(text)
			}
			story.gitHub.pulls[0].Title = "Update web to 3.10"
			if got := story.poll(); !strings.Contains(got.codes, string(policy.NewerRelease)) {
				t.Errorf("decision = %+v", got)
			}
			var detail string
			if err := story.pool.QueryRow(t.Context(), `SELECT reason->>'detail' FROM decisions, jsonb_array_elements(reasons) AS reason WHERE reason->>'code' = $1 ORDER BY id DESC LIMIT 1`, policy.NewerRelease).Scan(&detail); err != nil || !strings.Contains(detail, "the registry also lists 3.11,") || !strings.Contains(detail, "two_number_tags_move") {
				t.Errorf("detail = %q, %v", detail, err)
			}
		})
	}
}

// TestAnImageIsHeldWhileItsReleasesGoOnWithOtherNumbersInTheSuffix has a
// publisher who releases on a new base first, and much later on the old one
// too. Each release holds once peephole has seen it for two soaks.
func TestAnImageIsHeldWhileItsReleasesGoOnWithOtherNumbersInTheSuffix(t *testing.T) {
	t.Parallel()

	const pinnedTag, onNewBase, onOldBase = "1.2.4-alpine3.22", "1.2.5-alpine3.23", "1.2.5-alpine3.22"
	story := newTagStory(t)
	story.Push(newBuild, pinnedTag)
	for path, text := range story.gitHub.contents {
		story.gitHub.contents[path] = strings.NewReplacer(":1.2.3@", ":1.2.3-alpine3.22@", ":"+webTag+"@", ":"+pinnedTag+"@").Replace(text)
	}
	story.gitHub.pulls[0].Title = "Update web to " + pinnedTag
	const lastDetail = `SELECT reason->>'detail' FROM decisions, jsonb_array_elements(reasons) AS reason WHERE reason->>'code' = $1 ORDER BY id DESC LIMIT 1`
	for _, step := range []struct {
		name, release string
		after         time.Duration
		held          string
	}{
		{"no other release", "", 0, ""},
		{"the same release on a new base", "1.2.4-alpine3.23", 0, ""},
		{"a release on the new base only", onNewBase, 0, ""},
		{"two soaks later", "", 15 * day, "the registry also lists " + onNewBase + ", which peephole first saw at "},
		{"the release on the old base too", onOldBase, 0, ""},
		{"two more soaks later", "", 15 * day, "the registry also lists " + onOldBase + ", which appeared after "},
	} {
		if step.release != "" {
			story.Push(nextBuild, step.release)
		}
		story.wait(step.after)
		got := story.poll()
		if strings.Contains(got.codes, string(policy.NewerRelease)) != (step.held != "") {
			t.Errorf("%s: %+v", step.name, got)
		}
		var detail string
		if err := story.pool.QueryRow(t.Context(), lastDetail, policy.NewerRelease).Scan(&detail); step.held != "" && (err != nil || !strings.Contains(detail, step.held) || strings.Contains(detail, "; its suffix has other numbers than "+pinnedTag) != strings.Contains(step.held, onNewBase)) {
			t.Errorf("%s: detail = %q, %v", step.name, detail, err)
		}
		story.passed += upstream.PollAnswerAge
	}
	var lines int
	var known bool
	if err := story.pool.QueryRow(t.Context(), `SELECT count(DISTINCT line), bool_and(absent_at IS NOT NULL) FILTER (WHERE tag = $1) FROM listed_tags WHERE tag IN ($1, $2, $3)`, onOldBase, onNewBase, pinnedTag).Scan(&lines, &known); err != nil || lines != 2 || !known {
		t.Errorf("%d lines, the release on the old base has a date: %t, %v", lines, known, err)
	}
}
