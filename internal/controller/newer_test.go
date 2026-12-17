package controller_test

import (
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/controller"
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
	if _, err := f.pool.Exec(t.Context(), `UPDATE newer_tags SET absent_at = absent_at - interval '8 days'`); err != nil {
		t.Fatal(err)
	}
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.latest(t); got.outcome != policy.Hold || got.codes != string(policy.NewerRelease) {
		t.Errorf("after the soak: %+v", got)
	}
}
