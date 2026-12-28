package material_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/material"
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

func TestATagWithTheNotesOfAModuleOrAPackageMustStayWhatItWas(t *testing.T) {
	t.Parallel()

	approved := policy.Decision{Outcome: policy.Merge}
	const root, nested = "github.com/acme/lib", "github.com/acme/lib/sub/v2"
	for name, test := range map[string]struct {
		update   facts.Update
		releases []string
		want     []string
		change   func(*fakeGitHub)
		detail   string
	}{
		"unchanged": {lib(root, "v1.2.3", "v1.2.5"), []string{"v1.2.3", "v1.2.4", "v1.2.5"}, []string{"v1.2.5", "v1.2.4"}, func(*fakeGitHub) {}, ""},
		"the new version moved": {lib(root, "v1.2.3", "v1.2.5"), []string{"v1.2.4", "v1.2.5"}, []string{"v1.2.5", "v1.2.4"}, func(g *fakeGitHub) {
			g.objects = map[string]string{"acme/lib@v1.2.5": "second"}
		}, "the git tag v1.2.5 of acme/lib points to second. It pointed to first on 2026-05-01, when its release notes were first read for github.com/acme/lib"},
		"a version in between moved": {lib(root, "v1.2.3", "v1.2.5"), []string{"v1.2.4", "v1.2.5"}, []string{"v1.2.5", "v1.2.4"}, func(g *fakeGitHub) {
			g.objects = map[string]string{"acme/lib@v1.2.4": "second"}
		}, "the git tag v1.2.4 of acme/lib points to second"},
		"gone": {lib(root, "v1.2.4", "v1.2.5"), []string{"v1.2.5"}, []string{"v1.2.5"}, func(g *fakeGitHub) { g.releases = nil }, "the git tag v1.2.5 of acme/lib can no longer be found"},
		"another version moved": {lib(root, "v1.2.4", "v1.2.5"), []string{"v1.2.4", "v1.2.5"}, []string{"v1.2.5"}, func(g *fakeGitHub) {
			g.objects = map[string]string{"acme/lib@v1.2.4": "second"}
		}, ""},
		"in a directory": {lib(nested, "v2.0.0", "v2.0.1"), []string{"sub/v2.0.1", "v2.0.1"}, []string{"sub/v2.0.1"}, func(g *fakeGitHub) {
			g.objects = map[string]string{"acme/lib@sub/v2.0.1": "second"}
		}, "the git tag sub/v2.0.1 of acme/lib points to second"},
		"a package, unchanged": {locked(globPackage, "3.4.0", "3.4.2"), []string{"v3.4.0", "v3.4.1", "v3.4.2"}, []string{"v3.4.2", "v3.4.1"}, func(*fakeGitHub) {}, ""},
		"the new version of a package moved": {locked(globPackage, "3.4.0", "3.4.2"), []string{"v3.4.1", "v3.4.2"}, []string{"v3.4.2", "v3.4.1"}, func(g *fakeGitHub) {
			g.objects = map[string]string{"acme/lib@v3.4.2": "second"}
		}, "the git tag v3.4.2 of acme/lib points to second. It pointed to first on 2026-05-01, when its release notes were first read for " + globPackage},
		"a version of a package in between moved": {locked(globPackage, "3.4.0", "3.4.2"), []string{"v3.4.1", "v3.4.2"}, []string{"v3.4.2", "v3.4.1"}, func(g *fakeGitHub) {
			g.objects = map[string]string{"acme/lib@v3.4.1": "second"}
		}, "the git tag v3.4.1 of acme/lib points to second"},
		"a package, gone": {locked(globPackage, "3.4.0", "3.4.1"), []string{"v3.4.1"}, []string{"v3.4.1"}, func(g *fakeGitHub) { g.releases = nil }, "the git tag v3.4.1 of acme/lib can no longer be found"},
		"a package under its own tags": {locked("acme-example-named", "3.4.0", "3.4.1"), []string{"named-3.4.1", "v3.4.1"}, []string{"named-3.4.1"}, func(g *fakeGitHub) {
			g.objects = map[string]string{"acme/lib@named-3.4.1": "second", "acme/lib@v3.4.1": "second"}
		}, "the git tag named-3.4.1 of acme/lib points to second"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub, reviews := &fakeGitHub{releases: released(test.releases...)}, &fakeStore{state: missing}
			desk, snapshot := newDesk(t, gitHub, reviews), facts.Snapshot{Updates: []facts.Update{test.update}}
			if _, err := desk.Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil || len(reviews.added) != 1 {
				t.Fatalf("%d reviews, obstacles %v, %v", len(reviews.added), reviews.obstacles, err)
			}
			var tags []string
			for index := range reviews.proofs {
				tags = append(tags, reviews.proofs[index].Tag)
				reviews.proofs[index].FirstUsedAt = time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC)
			}
			if !slices.Equal(tags, test.want) {
				t.Fatalf("remembered %v, want %v", tags, test.want)
			}
			test.change(gitHub)
			decision, err := desk.Offer(t.Context(), store.Lease{}, approved, snapshot)
			if err != nil {
				t.Fatal(err)
			}
			if test.detail == "" {
				if decision.Outcome != policy.Merge || reviews.voided != 0 {
					t.Errorf("decision = %+v, %d voided", decision, reviews.voided)
				}
				return
			}
			last := decision.Reasons[len(decision.Reasons)-1]
			if decision.Outcome != policy.NeedsPerson || last.Code != policy.SourceTagMoved || !strings.HasPrefix(last.Detail, test.detail) || reviews.voided != 1 {
				t.Errorf("decision = %+v, want %q, %d voided", decision, test.detail, reviews.voided)
			}
		})
	}
}

// TestAMovedTagOfALongerVersionDoesNotMatterToAPackage has version 3.5 of a
// package and a tag that was read for 3.5.0.1, which is another release.
func TestAMovedTagOfALongerVersionDoesNotMatterToAPackage(t *testing.T) {
	t.Parallel()

	gitHub := &fakeGitHub{releases: released("v3.5", "v3.5.0.1"), objects: map[string]string{"acme/lib@v3.5.0.1": "second"}}
	reviews := &fakeStore{state: missing, proofs: []store.TagProof{{Repository: "acme/lib", Tag: "v3.5.0.1", Object: "first"}}}
	decision, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: []facts.Update{locked(globPackage, "3.4.2", "3.5")}})
	if err != nil || decision.Outcome != waiting.Outcome || len(reviews.added) != 1 {
		t.Errorf("decision = %+v, %d reviews, %v", decision, len(reviews.added), err)
	}
}

func TestAMovedTagDoesNotMatterToAModuleThatIsNeverBuilt(t *testing.T) {
	t.Parallel()

	rules, err := policy.Parse([]byte(unbuiltPolicy))
	if err != nil {
		t.Fatal(err)
	}
	for name, notBuilt := range map[string]bool{"built": false, "never built": true} {
		update := lib("github.com/acme/lib", "v1.2.4", "v1.2.5")
		update.NotBuilt = notBuilt
		gitHub := &fakeGitHub{releases: released("v1.2.5"), objects: map[string]string{"acme/lib@v1.2.5": "second"}, archive: pack(t, nil)}
		reviews := &fakeStore{state: missing, proofs: []store.TagProof{{Repository: "acme/lib", Tag: "v1.2.5", Object: "first"}}}
		desk := &material.Desk{GitHub: gitHub, Store: reviews, Policy: rules, Sources: "digest", GitHubCom: true}
		snapshot := facts.Snapshot{Subject: facts.Subject{Repository: "acme/shop"}, Updates: []facts.Update{update}}
		decision, err := desk.Offer(t.Context(), store.Lease{}, waiting, snapshot)
		if err != nil || (decision.Outcome == policy.NeedsPerson) == notBuilt || (len(reviews.added) == 1) != notBuilt {
			t.Errorf("%s: %d reviews, %+v, %v", name, len(reviews.added), decision, err)
		}
	}
}

func TestASourceUnderAnotherNameIsNotRead(t *testing.T) {
	t.Parallel()

	const renamed = "was renamed or moved, and nothing is read under its new name"
	for name, test := range map[string]struct {
		image    string
		from, to string
	}{
		"a new version":                     {"quay.io/acme/web", "1.2.3", "1.2.4"},
		"a rebuild that tags would prove":   {"quay.io/acme/web", "1.2.4", "1.2.4"},
		"a rebuild under a moving tag":      {"quay.io/acme/web", "latest", "latest"},
		"a new version, source by its name": {"ghcr.io/acme/web", "1.2.3", "1.2.4"},
		"a rebuild, source by its name":     {"ghcr.io/acme/web", "1.2.4", "1.2.4"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub := &fakeGitHub{releases: map[string]string{"acme/web@v1.2.4": "four"}, renamed: map[string]string{"acme/web": "acme/site"}}
			found := collect(t, gitHub, image(test.image, test.from, test.to))
			if found.decision.Outcome != policy.NeedsPerson || !strings.Contains(found.obstacles, renamed) || len(gitHub.reads) != 0 {
				t.Errorf("obstacles %q, read %q", found.obstacles, gitHub.reads)
			}
			same := &fakeGitHub{releases: gitHub.releases, renamed: map[string]string{"acme/web": "Acme/Web"}}
			if found := collect(t, same, image(test.image, test.from, test.to)); strings.Contains(found.obstacles, renamed) {
				t.Errorf("another spelling counts as another name: %q", found.obstacles)
			}
		})
	}
}

func TestARebuildThatPackagesExplainStillNeedsTheNameOfItsSource(t *testing.T) {
	t.Parallel()

	for today, outcome := range map[string]policy.Outcome{"acme/web": waiting.Outcome, "acme/site": policy.NeedsPerson} {
		updates := []facts.Update{image("quay.io/acme/web", "latest", "latest")}
		scans := plainScan(updates)
		scans.Updates[0].Rebuild = &facts.Rebuild{Identical: true}
		gitHub, reviews := &fakeGitHub{renamed: map[string]string{"acme/web": today}}, &fakeStore{state: missing}
		decision, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: updates, Advisories: scans})
		if err != nil || decision.Outcome != outcome || (len(reviews.added) == 1) != (outcome == waiting.Outcome) {
			t.Errorf("%s: decision %+v, %d reviews, %v", today, decision, len(reviews.added), err)
		}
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
