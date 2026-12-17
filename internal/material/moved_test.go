package material_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

func rebuild() facts.Snapshot {
	update := image("quay.io/acme/web", "1.2.3", "1.2.3")
	update.NewDigest = "sha256:new"
	return facts.Snapshot{Updates: []facts.Update{update}}
}

func TestATagThatProvedAVersionMustStayWhatItWas(t *testing.T) {
	t.Parallel()

	approved := policy.Decision{Outcome: policy.Merge}
	down := errors.New("down")
	const usedTag = "acme/web@v1.2.3"
	move := func(g *fakeGitHub, _ *fakeStore) { g.objects = map[string]string{usedTag: "second"} }
	for name, test := range map[string]struct {
		decision policy.Decision
		change   func(*fakeGitHub, *fakeStore)
		outcome  policy.Outcome
		detail   string
		voided   int
		failed   bool
	}{
		"unchanged":           {approved, func(*fakeGitHub, *fakeStore) {}, policy.Merge, "", 0, false},
		"moved":               {approved, move, policy.NeedsPerson, "v1.2.3 of acme/web points to second. It pointed to first on 2026-05-01", 1, false},
		"moved while waiting": {waiting, move, policy.NeedsPerson, "points to second", 1, false},
		"deleted":             {approved, func(g *fakeGitHub, _ *fakeStore) { g.extra = nil }, policy.NeedsPerson, "v1.2.3 of acme/web can no longer be found", 1, false},
		"deleted, longer tag": {approved, func(g *fakeGitHub, _ *fakeStore) { g.extra = []string{"acme/web@v1.2.30"} }, policy.NeedsPerson, "can no longer be found", 1, false},
		"replaced by another": {approved, func(g *fakeGitHub, _ *fakeStore) { g.extra = []string{"acme/web@1.2.3"} }, policy.NeedsPerson, "v1.2.3 of acme/web can no longer be found", 1, false},
		"repository deleted": {approved, func(g *fakeGitHub, _ *fakeStore) {
			g.extra, g.failures = nil, map[string]error{"tags": github.ErrNotFound}
		}, policy.NeedsPerson, "can no longer be found", 1, false},
		"list is cut": {approved, func(g *fakeGitHub, _ *fakeStore) {
			g.extra, g.failures = nil, map[string]error{"tags": github.ErrIncomplete}
		}, policy.NeedsPerson, "can no longer be found", 1, false},
		"another tag moved": {approved, func(g *fakeGitHub, s *fakeStore) {
			s.proofs = append(s.proofs, store.TagProof{Repository: "acme/web", Tag: "v1.2.4", Object: "x"})
		}, policy.Merge, "", 0, false},
		"GitHub down": {approved, func(g *fakeGitHub, _ *fakeStore) { g.failures = map[string]error{"tags": down} }, policy.Hold, "it is not known whether the git tags", 0, true},
		"memory down": {approved, func(_ *fakeGitHub, s *fakeStore) { s.recallErr = down }, policy.Hold, "it is not known whether the git tags", 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub, reviews := &fakeGitHub{extra: []string{usedTag}}, &fakeStore{state: missing}
			desk := newDesk(t, gitHub, reviews)
			if _, err := desk.Offer(t.Context(), store.Lease{}, waiting, rebuild()); err != nil || len(reviews.added) != 1 || len(reviews.proofs) != 1 {
				t.Fatalf("%d reviews, proofs %v, %v", len(reviews.added), reviews.proofs, err)
			}
			reviews.proofs[0].FirstUsedAt = time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC)
			test.change(gitHub, reviews)
			decision, err := desk.Offer(t.Context(), store.Lease{}, test.decision, rebuild())
			if decision.Outcome != test.outcome || (err != nil) != test.failed || reviews.voided != test.voided || len(reviews.obstacles) != test.voided {
				t.Fatalf("decision %+v, error %v, %d voided, obstacles %v", decision, err, reviews.voided, reviews.obstacles)
			}
			if test.detail == "" {
				return
			}
			last := decision.Reasons[len(decision.Reasons)-1]
			if !strings.Contains(last.Detail, test.detail) || (last.Code == policy.SourceTagMoved) != (test.voided == 1) {
				t.Errorf("reason = %+v, want %q", last, test.detail)
			}
		})
	}
}

func TestAMovedTagProvesNothingForLaterUpdates(t *testing.T) {
	t.Parallel()

	for name, gitHub := range map[string]*fakeGitHub{
		"moved":                    {extra: []string{"acme/web@v1.2.3"}, objects: map[string]string{"acme/web@v1.2.3": "second"}},
		"gone, with release notes": {releases: map[string]string{"acme/web@1.2.3": "three"}},
	} {
		reviews := &fakeStore{state: missing, proofs: []store.TagProof{{Repository: "acme/web", Tag: "v1.2.3", Object: "first"}}}
		decision, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, rebuild())
		if err != nil || len(reviews.added) != 0 || reviews.voided != 0 || len(reviews.obstacles) != 1 || reviews.obstacles[0].Kind != review.SourceTagMoved || decision.Outcome != policy.NeedsPerson {
			t.Errorf("%s: %d reviews, obstacles %v, %+v, %v", name, len(reviews.added), reviews.obstacles, decision, err)
		}
	}
}

func TestAMovedTagDoesNotMatterToAnUpdateItProvedNothingFor(t *testing.T) {
	t.Parallel()

	gitHub := &fakeGitHub{releases: map[string]string{"acme/web@v1.2.3": "three"}, objects: map[string]string{"acme/web@v1.2.3": "second"}}
	reviews := &fakeStore{state: missing, proofs: []store.TagProof{{Repository: "acme/web", Tag: "v1.2.3", Object: "first"}}}
	snapshot := facts.Snapshot{Updates: []facts.Update{image("quay.io/acme/web", "1.2.2", "1.2.3")}}
	if _, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil || len(reviews.added) != 1 {
		t.Errorf("%d reviews, obstacles %v, %v", len(reviews.added), reviews.obstacles, err)
	}
}

func TestOnlyTagsThatProveSomethingAreRemembered(t *testing.T) {
	t.Parallel()

	gitHub := &fakeGitHub{extra: []string{"acme/web@v1.2.3", "acme/web@1.2.3", "acme/web@v1.2.3-rc.1", "acme/web@v1.2.4"}, releases: map[string]string{"acme/operator@v2.0.0": "two"}}
	reviews := &fakeStore{state: missing}
	snapshot := rebuild()
	snapshot.Updates = append(snapshot.Updates, image("ghcr.io/acme/operator", "1.9.0", "2.0.0"))
	if _, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil {
		t.Fatal(err)
	}
	want := []store.TagProof{{Repository: "acme/web", Tag: "1.2.3", Object: "first"}, {Repository: "acme/web", Tag: "v1.2.3", Object: "first"}}
	if !slices.Equal(reviews.proofs, want) {
		t.Errorf("remembered %v, want %v", reviews.proofs, want)
	}
}

func TestNothingIsOfferedWhenAProofCannotBeRemembered(t *testing.T) {
	t.Parallel()

	down := errors.New("down")
	reviews := &fakeStore{state: missing, rememberErr: down}
	if _, err := newDesk(t, &fakeGitHub{extra: []string{"acme/web@v1.2.3"}}, reviews).Offer(t.Context(), store.Lease{}, waiting, rebuild()); !errors.Is(err, down) || len(reviews.added) != 0 {
		t.Errorf("%d reviews, %v", len(reviews.added), err)
	}
}
