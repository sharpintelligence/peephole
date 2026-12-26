package material_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/forgejo"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	forgeHost   = "codeberg.org"
	forgedImage = "quay.io/acme/forged"
	hubImage    = "quay.io/acme/web"
)

// fakeForge is one Forgejo host with the repositories of a fakeGitHub.
type fakeForge struct {
	upstream *fakeGitHub
	requests []string
}

func (f *fakeForge) Repository(ctx context.Context, host, name string) (github.Repository, error) {
	f.requests = append(f.requests, "repository "+host+"/"+name)
	if host != forgeHost {
		return github.Repository{}, github.ErrNotFound
	}
	return f.upstream.Repository(ctx, "", name)
}

func (f *fakeForge) Tags(ctx context.Context, host, name, prefix string) ([]github.Tag, error) {
	f.requests = append(f.requests, "tags "+host+"/"+name+" "+prefix)
	if host != forgeHost {
		return nil, nil
	}
	return f.upstream.Tags(ctx, "", name, prefix)
}

func (f *fakeForge) Release(ctx context.Context, host, name, tag string) (github.Release, error) {
	f.requests = append(f.requests, "release "+host+"/"+name+" "+tag)
	if host != forgeHost {
		return github.Release{}, github.ErrNotFound
	}
	return f.upstream.Release(ctx, "", name, tag)
}

func (f *fakeForge) requestsFor(source string) []string {
	var requests []string
	for _, request := range f.requests {
		requests = append(requests, strings.Replace(request, " "+forgeHost+"/"+source, "", 1))
	}
	return requests
}

// onForge puts what a source holds on the Forgejo host and leaves GitHub empty.
func onForge(upstream *fakeGitHub) (*fakeGitHub, *fakeForge) {
	forge := &fakeForge{upstream: upstream}
	return &fakeGitHub{forge: forge}, forge
}

func TestAForgejoSourceIsReadLikeOneOnGitHub(t *testing.T) {
	t.Parallel()

	many := map[string]string{}
	for patch := range 20 {
		many[fmt.Sprintf("acme/web@v1.2.%d", patch)] = "x"
	}
	five := map[string]string{"acme/web@v1.2.5": "five"}
	for name, test := range map[string]struct {
		from, to string
		upstream fakeGitHub
		want     string
		notes    int
		proofs   int
	}{
		"new version with a release":   {"1.2.4", "1.2.5", fakeGitHub{releases: five}, "", 1, 0},
		"every release in between":     {"1.2.3", "1.2.5", fakeGitHub{releases: map[string]string{"acme/web@v1.2.4": "four", "acme/web@v1.2.5": "five", "acme/web@v1.2.6": "six"}}, "", 2, 0},
		"tag without a release":        {"1.2.4", "1.2.5", fakeGitHub{extra: []string{"acme/web@v1.2.5"}}, "no release for the new version", 0, 0},
		"no tags at all":               {"1.2.4", "1.2.5", fakeGitHub{}, "no release for the new version", 0, 0},
		"skipped release in between":   {"1.2.3", "1.2.5", fakeGitHub{releases: five, extra: []string{"acme/web@v1.2.4"}}, "has a tag and no release (IMAGE 1.2.4)", 0, 0},
		"only with a suffix":           {"1.2.3", "1.2.5", fakeGitHub{releases: five, extra: []string{"acme/web@v1.2.4-hotfix1"}}, "only with a suffix", 0, 0},
		"notes are empty":              {"1.2.4", "1.2.5", fakeGitHub{releases: map[string]string{"acme/web@v1.2.5": " "}}, "a release has no notes", 0, 0},
		"notes are cut":                {"1.2.4", "1.2.5", fakeGitHub{releases: map[string]string{"acme/web@v1.2.5": strings.Repeat("x", 40<<10)}}, "the notes of a release are cut", 0, 0},
		"too many releases":            {"1.2.1", "1.2.19", fakeGitHub{releases: many}, "too many releases", 0, 0},
		"list is not complete":         {"1.2.4", "1.2.5", fakeGitHub{releases: five, failures: map[string]error{"tags": github.ErrIncomplete}}, "too many tags", 0, 0},
		"repository is private":        {"1.2.4", "1.2.5", fakeGitHub{releases: five, private: map[string]bool{"acme/web": true}}, "not public", 0, 0},
		"repository cannot be read":    {"1.2.4", "1.2.5", fakeGitHub{releases: five, failures: map[string]error{"public": github.ErrNotFound}}, "not public", 0, 0},
		"rebuild that tags prove":      {"1.2.3", "1.2.3", fakeGitHub{extra: []string{"acme/web@v1.2.3", "acme/web@v1.2.4"}}, "", 0, 1},
		"rebuild without any tag":      {"1.2.3", "1.2.3", fakeGitHub{}, "names no full version", 0, 0},
		"rebuild with a longer one":    {"1.2.3", "1.2.3", fakeGitHub{releases: map[string]string{"acme/web@1.2.3": "three", "acme/web@1.2.3.10": "ten"}}, "", 2, 0},
		"rebuild of a private source":  {"1.2.3", "1.2.3", fakeGitHub{extra: []string{"acme/web@v1.2.3"}, private: map[string]bool{"acme/web": true}}, "names no full version", 0, 0},
		"rebuild, list not complete":   {"1.2.3", "1.2.3", fakeGitHub{extra: []string{"acme/web@v1.2.3"}, failures: map[string]error{"tags": github.ErrIncomplete}}, "names no full version", 0, 0},
		"version that cannot be read":  {"1.2.4", "1.2.5-alpine", fakeGitHub{releases: five}, "cannot be read from an image tag", 0, 0},
		"release candidate by its tag": {"1.2.5-rc.1", "1.2.5-rc.1", fakeGitHub{releases: map[string]string{"acme/web@v1.2.5-rc.1": "candidate"}}, "", 1, 0},
		"candidate in another case":    {"1.2.5-RC.1", "1.2.5-RC.1", fakeGitHub{releases: map[string]string{"acme/web@v1.2.5-rc.1": "candidate"}}, "names no full version", 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			onGitHub, idle := test.upstream, &fakeForge{upstream: &fakeGitHub{}}
			onGitHub.forge = idle
			hubReviews := &fakeStore{state: missing}
			hub := collectInto(t, hubReviews, &onGitHub, image(hubImage, test.from, test.to))

			held := test.upstream
			empty, forge := onForge(&held)
			forgeReviews := &fakeStore{state: missing}
			forged := collectInto(t, forgeReviews, empty, image(forgedImage, test.from, test.to))

			want := strings.ReplaceAll(test.want, "IMAGE", forgedImage)
			if !strings.Contains(forged.obstacles, want) || (want == "") != (forged.obstacles == "") || len(forged.ReleaseNotes) != test.notes {
				t.Errorf("on the Forgejo host: obstacles %q with %d notes, want %q with %d", forged.obstacles, len(forged.ReleaseNotes), want, test.notes)
			}
			if same := strings.ReplaceAll(hub.obstacles, hubImage, forgedImage); same != forged.obstacles || len(hub.ReleaseNotes) != len(forged.ReleaseNotes) {
				t.Errorf("GitHub gives %q with %d notes, the Forgejo host %q with %d", same, len(hub.ReleaseNotes), forged.obstacles, len(forged.ReleaseNotes))
			}
			for index, note := range forged.ReleaseNotes {
				if other := hub.ReleaseNotes[index]; note.Version != other.Version || note.Text != other.Text || note.Package != forgedImage {
					t.Errorf("note %d = %+v, on GitHub %+v", index, note, other)
				}
			}
			var proofs []store.TagProof
			for range test.proofs {
				proofs = append(proofs, store.TagProof{Repository: forgeHost + "/acme/web", Tag: "v1.2.3", Object: "first"})
			}
			if !slices.Equal(forgeReviews.proofs, proofs) || len(hubReviews.proofs) != test.proofs {
				t.Errorf("proofs on the Forgejo host %v, on GitHub %v, want %v", forgeReviews.proofs, hubReviews.proofs, proofs)
			}
			if len(empty.asked)+len(empty.reads) != 0 || len(forge.requests) == 0 {
				t.Errorf("GitHub was asked %v %v for a source on a Forgejo host, which was asked %v", empty.asked, empty.reads, forge.requests)
			}
			if len(idle.requests) != 0 {
				t.Errorf("the Forgejo host was asked %v for a source on GitHub", idle.requests)
			}
		})
	}
}

func TestARedirectOfAForgejoHostIsNotFollowed(t *testing.T) {
	t.Parallel()

	moved := fmt.Errorf("%w: %w", github.ErrNotFound, forgejo.ErrRedirected)
	for name, test := range map[string]struct {
		update facts.Update
		want   string
	}{
		"new version": {image(forgedImage, "1.2.4", "1.2.5"), "answers with a redirect to another place, which is not followed (quay.io/acme/forged 1.2.5)"},
		"rebuild":     {image(forgedImage, "1.2.3", "1.2.3"), "names no full version"},
	} {
		gitHub, forge := onForge(&fakeGitHub{releases: map[string]string{"acme/web@v1.2.5": "five", "acme/web@v1.2.3": "three"}, failures: map[string]error{"public": moved}})
		reviews := &fakeStore{state: missing}
		found := collectInto(t, reviews, gitHub, test.update)
		if !strings.Contains(found.obstacles, test.want) || len(reviews.proofs) != 0 || found.decision.Outcome != policy.NeedsPerson {
			t.Errorf("%s: obstacles %q, proofs %v, %+v", name, found.obstacles, reviews.proofs, found.decision)
		}
		if slices.ContainsFunc(forge.requests, func(request string) bool { return request != "repository codeberg.org/acme/web" }) {
			t.Errorf("%s: requests = %v", name, forge.requests)
		}
	}
}

func TestAForgejoSourceIsNotKnownWithoutAForge(t *testing.T) {
	t.Parallel()

	for name, update := range map[string]facts.Update{"new version": image(forgedImage, "1.2.4", "1.2.5"), "rebuild": image(forgedImage, "1.2.3", "1.2.3")} {
		gitHub := &fakeGitHub{releases: map[string]string{"acme/web@v1.2.5": "five", "acme/web@v1.2.3": "three"}}
		reviews := &fakeStore{state: missing}
		found := collectInto(t, reviews, gitHub, update)
		if !strings.Contains(found.obstacles, "no repository is known") || len(reviews.proofs) != 0 || len(gitHub.asked)+len(gitHub.reads) != 0 {
			t.Errorf("%s: obstacles %q, proofs %v, GitHub asked %v %v", name, found.obstacles, reviews.proofs, gitHub.asked, gitHub.reads)
		}
	}
}

func TestSourcesOfOneNameOnTwoHostsShareNoProofs(t *testing.T) {
	t.Parallel()

	forge := &fakeForge{upstream: &fakeGitHub{extra: []string{"acme/web@v1.2.3"}, objects: map[string]string{"acme/web@v1.2.3": "elsewhere"}}}
	gitHub := &fakeGitHub{extra: []string{"acme/web@v1.2.3"}, forge: forge}
	reviews := &fakeStore{}
	for _, name := range []string{hubImage, forgedImage, hubImage, forgedImage} {
		reviews = &fakeStore{state: missing, proofs: reviews.proofs}
		if found := collectInto(t, reviews, gitHub, image(name, "1.2.3", "1.2.3")); found.obstacles != "" {
			t.Fatalf("%s: obstacles %q", name, found.obstacles)
		}
	}
	want := []store.TagProof{{Repository: "acme/web", Tag: "v1.2.3", Object: "first"}, {Repository: "codeberg.org/acme/web", Tag: "v1.2.3", Object: "elsewhere"}}
	if !slices.Equal(reviews.proofs, want) {
		t.Errorf("proofs = %v, want %v", reviews.proofs, want)
	}
}

func TestATagOfAForgejoSourceMustStayWhatItWas(t *testing.T) {
	t.Parallel()

	approved := policy.Decision{Outcome: policy.Merge}
	down := errors.New("down")
	const usedTag = "acme/web@v1.2.3"
	for name, test := range map[string]struct {
		change  func(*fakeGitHub)
		outcome policy.Outcome
		detail  string
		voided  int
		failed  bool
	}{
		"unchanged": {func(*fakeGitHub) {}, policy.Merge, "", 0, false},
		"moved":     {func(g *fakeGitHub) { g.objects = map[string]string{usedTag: "second"} }, policy.NeedsPerson, "v1.2.3 of codeberg.org/acme/web points to second. It pointed to first on 2026-05-01", 1, false},
		"deleted":   {func(g *fakeGitHub) { g.extra = nil }, policy.NeedsPerson, "v1.2.3 of codeberg.org/acme/web can no longer be found", 1, false},
		"host down": {func(g *fakeGitHub) { g.failures = map[string]error{"tags": down} }, policy.Hold, "it is not known whether the git tags", 0, true},
		"limited": {func(g *fakeGitHub) {
			g.failures = map[string]error{"tags": &forgejo.LimitError{Host: forgeHost, Until: time.Now().Add(time.Hour)}}
		}, policy.Hold, "it is not known whether the git tags", 0, true},
		"redirected": {func(g *fakeGitHub) { g.failures = map[string]error{"tags": errors.New("status 301")} }, policy.Hold, "it is not known whether the git tags", 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			update := image(forgedImage, "1.2.3", "1.2.3")
			update.NewDigest = "sha256:new"
			snapshot := facts.Snapshot{Updates: []facts.Update{update}}
			gitHub, forge := onForge(&fakeGitHub{extra: []string{usedTag}})
			reviews := &fakeStore{state: missing}
			desk := newDesk(t, gitHub, reviews)
			if _, err := desk.Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil || len(reviews.added) != 1 || len(reviews.proofs) != 1 {
				t.Fatalf("%d reviews, proofs %v, %v", len(reviews.added), reviews.proofs, err)
			}
			reviews.proofs[0].FirstUsedAt = time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC)
			test.change(forge.upstream)
			forge.requests = nil
			decision, err := desk.Offer(t.Context(), store.Lease{}, approved, snapshot)
			if decision.Outcome != test.outcome || (err != nil) != test.failed || reviews.voided != test.voided {
				t.Fatalf("decision %+v, error %v, %d voided, obstacles %v", decision, err, reviews.voided, reviews.obstacles)
			}
			if last := decision.Reasons; test.detail != "" && !strings.Contains(last[len(last)-1].Detail, test.detail) {
				t.Errorf("reason = %+v, want %q", last[len(last)-1], test.detail)
			}
			if !slices.Equal(forge.requests, []string{"tags codeberg.org/acme/web v1.2.3"}) || len(gitHub.asked)+len(gitHub.reads) != 0 {
				t.Errorf("the Forgejo host was asked %v and GitHub %v %v", forge.requests, gitHub.asked, gitHub.reads)
			}
		})
	}
}

// requestsFor returns what a GitHub was asked about a source, in the words of a fakeForge.
func (f *fakeGitHub) requestsFor(source string) []string {
	var requests []string
	for _, name := range f.asked {
		requests = append(requests, "repository "+name)
	}
	requests = append(requests, f.reads...)
	for index, request := range requests {
		requests[index] = strings.Replace(request, " "+source, "", 1)
	}
	return requests
}

// TestRequestsToASourceAreCounted fixes how often one collection asks a
// source, which can be a host that a community runs.
func TestRequestsToASourceAreCounted(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		from, to string
		upstream fakeGitHub
		want     []string
	}{
		"two releases": {"1.2.3", "1.2.5", fakeGitHub{releases: map[string]string{"acme/web@v1.2.4": "four", "acme/web@v1.2.5": "five"}}, []string{
			"repository", "tags 1.2", "tags v1.2", "release v1.2.5", "release v1.2.4",
		}},
		"a new major version": {"1.9.0", "2.0.0", fakeGitHub{releases: map[string]string{"acme/web@v2.0.0": "two"}}, []string{
			"repository", "tags ", "tags v", "release v2.0.0",
		}},
		"tag in both spellings": {"1.2.4", "1.2.5", fakeGitHub{releases: map[string]string{"acme/web@v1.2.5": "five"}, extra: []string{"acme/web@1.2.5"}}, []string{
			"repository", "tags 1.2", "tags v1.2", "release 1.2.5", "release v1.2.5",
		}},
		"rebuild": {"1.2.3", "1.2.3", fakeGitHub{extra: []string{"acme/web@v1.2.3"}}, []string{
			"repository", "tags 1.2.3", "tags v1.2.3",
		}},
		"rebuild that no tag proves": {"1.2.3", "1.2.3", fakeGitHub{}, []string{
			"repository", "tags 1.2.3", "tags v1.2.3", "repository", "tags 1.2.3", "tags v1.2.3",
		}},
		"not readable":          {"1.2.4", "1.2.5", fakeGitHub{private: map[string]bool{"acme/web": true}}, []string{"repository"}},
		"rebuild, not readable": {"1.2.3", "1.2.3", fakeGitHub{private: map[string]bool{"acme/web": true}}, []string{"repository", "repository"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			onGitHub, held := test.upstream, test.upstream
			collect(t, &onGitHub, image(hubImage, test.from, test.to))
			if got := onGitHub.requestsFor("acme/web"); !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(test.want))) {
				t.Errorf("%d requests to GitHub = %q, want %q", len(got), got, test.want)
			}
			empty, forge := onForge(&held)
			collect(t, empty, image(forgedImage, test.from, test.to))
			if got := forge.requestsFor("acme/web"); !slices.Equal(got, test.want) {
				t.Errorf("%d requests to the Forgejo host = %q, want %q", len(got), got, test.want)
			}
		})
	}
}

func TestAReleaseTagIsListedInBothSpellings(t *testing.T) {
	t.Parallel()

	gitHub := &fakeGitHub{extra: []string{"acme/web@v1.2.3"}}
	collect(t, gitHub, image("quay.io/acme/open", "1.2.3", "1.2.3"))
	if got, want := gitHub.requestsFor("acme/web"), []string{"repository", "tags v1.2.3", "tags 1.2.3"}; !slices.Equal(got, want) {
		t.Errorf("requests = %q, want %q", got, want)
	}
}

// TestAWaitingRebuildCostsOneRequestForEachTag counts one poll of a rebuild
// whose version git tags proved, in one spelling or in both.
func TestAWaitingRebuildCostsOneRequestForEachTag(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ tags, want []string }{
		"one tag":        {[]string{"acme/web@v1.2.3"}, []string{"tags v1.2.3"}},
		"both spellings": {[]string{"acme/web@1.2.3", "acme/web@v1.2.3"}, []string{"tags 1.2.3", "tags v1.2.3"}},
	} {
		for _, name := range []string{name + " on GitHub", name + " on a Forgejo host"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				held := &fakeGitHub{extra: test.tags}
				gitHub, forge, source := held, &fakeForge{upstream: held}, hubImage
				if strings.HasSuffix(name, "host") {
					gitHub, forge = onForge(held)
					source = forgedImage
				}
				desk := newDesk(t, gitHub, &fakeStore{state: missing})
				snapshot := facts.Snapshot{Updates: []facts.Update{image(source, "1.2.3", "1.2.3")}}
				if _, err := desk.Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil {
					t.Fatal(err)
				}
				for range 2 {
					gitHub.asked, gitHub.reads, forge.requests = nil, nil, nil
					if _, err := desk.Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil {
						t.Fatal(err)
					}
					if got := append(gitHub.requestsFor("acme/web"), forge.requestsFor("acme/web")...); !slices.Equal(got, test.want) {
						t.Errorf("requests of one poll = %q, want %q", got, test.want)
					}
				}
			})
		}
	}
}

func TestASourceIsReadWhereThePolicySaysItIs(t *testing.T) {
	t.Parallel()

	gitHub, forge := onForge(&fakeGitHub{private: map[string]bool{"acme/web": true}})
	desk := newDesk(t, gitHub, &fakeStore{})
	for _, source := range desk.Policy.ReleaseSources {
		found, err := desk.Source(t.Context(), "acme/shop", source)
		if onHost := source.Forgejo != ""; err != nil || found.Public == onHost {
			t.Errorf("%s: %+v, %v", source.Key(), found, err)
		}
	}
	if !slices.Equal(forge.requests, []string{"repository codeberg.org/acme/web"}) || len(gitHub.asked) != len(desk.Policy.ReleaseSources)-1 {
		t.Errorf("the Forgejo host was asked %v and GitHub %v", forge.requests, gitHub.asked)
	}
}
