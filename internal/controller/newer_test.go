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
