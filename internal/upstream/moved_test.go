package upstream_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/upstream"
	"github.com/sharpintelligence/peephole/internal/upstream/registrytest"
)

const movedTag = "1.2.4"

func pinnedTo(digest string) facts.Update {
	return facts.Update{Datasource: facts.Container, Package: registrytest.Host + "/acme/web", NewVersion: movedTag, NewDigest: digest}
}

func resolverFor(registry *registrytest.Registry) *upstream.Resolver {
	return upstream.New(registry.Client(), upstream.DockerHub, func() time.Time { return now })
}

func TestWhatIsLeftOfContentATagNoLongerServes(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		remove  func(registry *registrytest.Registry, index string, platforms map[string]string)
		gone    string
		outcome outcome
	}{
		"everything":           {func(*registrytest.Registry, string, map[string]string) {}, "", outcome{availability: facts.Available, content: facts.ContentDiffers}},
		"attestation deleted":  {func(r *registrytest.Registry, _ string, p map[string]string) { r.DeleteContent(p["unknown/unknown"]) }, "", outcome{availability: facts.Available, content: facts.ContentDiffers}},
		"index deleted":        {func(r *registrytest.Registry, index string, _ map[string]string) { r.DeleteContent(index) }, "the pinned content can no longer be pulled from the registry", outcome{availability: facts.Available, content: facts.ContentDiffers}},
		"one platform deleted": {func(r *registrytest.Registry, _ string, p map[string]string) { r.DeleteContent(p["linux/arm64/v8"]) }, "the pinned content for linux/arm64/v8 can no longer be pulled from the registry", outcome{availability: facts.Available, content: facts.ContentDiffers}},
		"index not answered": {func(r *registrytest.Registry, index string, _ map[string]string) {
			r.Fail(index, http.StatusBadGateway)
		}, "", unreachable},
		"platform not answered": {func(r *registrytest.Registry, _ string, p map[string]string) {
			r.Fail(p["linux/amd64"], http.StatusTooManyRequests)
		}, "", unreachable},
		"index forbidden": {func(r *registrytest.Registry, index string, _ map[string]string) { r.Fail(index, http.StatusForbidden) }, "", unsupported},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			registry := registrytest.New(t, "acme/web")
			index, platforms := registry.PushIndex("old", movedTag, "linux/amd64", "linux/arm64/v8", "unknown/unknown")
			served := registry.Push(`{}`, movedTag)
			test.remove(registry, index, platforms)
			release, err := resolverFor(registry).Resolve(t.Context(), pinnedTo(index), upstream.PollAnswerAge)
			if got := describe(release, err); got != test.outcome || release.Gone != test.gone {
				t.Errorf("got %+v, gone %q, %v", got, release.Gone, err)
			}
			if release.ServedDigest != served || !release.CheckedAt.Equal(now) {
				t.Errorf("serves %s at %v, want %s however the lookup ends", release.ServedDigest, release.CheckedAt, served)
			}
		})
	}
}

func TestAnUnansweredTagServesNothing(t *testing.T) {
	t.Parallel()

	registry := registrytest.New(t, "acme/web")
	digest := registry.Push(`{}`, movedTag)
	registry.DeleteTag(movedTag)
	if release, err := resolverFor(registry).Resolve(t.Context(), pinnedTo(digest), upstream.PollAnswerAge); describe(release, err) != missing || release.ServedDigest != "" {
		t.Errorf("release = %+v, %v", release, err)
	}
	registry.Fail("", http.StatusBadGateway)
	if release, err := resolverFor(registry).Resolve(t.Context(), pinnedTo(digest), upstream.PollAnswerAge); describe(release, err) != unreachable || release.ServedDigest != "" {
		t.Errorf("release = %+v, %v", release, err)
	}
}

func TestTheIndexIsDownloadedOnce(t *testing.T) {
	t.Parallel()

	registry := registrytest.New(t, "acme/web")
	index, platforms := registry.PushIndex("old", movedTag, "linux/amd64")
	resolver := resolverFor(registry)
	resolve := func() facts.Release {
		t.Helper()
		release, err := resolver.Resolve(t.Context(), pinnedTo(index), upstream.MergeAnswerAge)
		if err != nil {
			t.Fatal(err)
		}
		return release
	}
	resolve()
	if got := registry.Requests(); !slices.Equal(got, []string{"HEAD " + movedTag}) {
		t.Errorf("requests while the tag serves the pinned content: %v", got)
	}
	registry.Push(`{}`, movedTag)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		resolve()
		want := []string{"HEAD " + movedTag, method + " " + index, "HEAD " + platforms["linux/amd64"]}
		if got := registry.Requests(); !slices.Equal(got, want) {
			t.Errorf("got  %v\nwant %v", got, want)
		}
	}
	registry.DeleteContent(index)
	if release := resolve(); release.Gone == "" {
		t.Error("content that was there before is not missed")
	}
}

// TestAnAnswerFromBeforeTheContentWasGoneIsNotReused asks one resolver twice at
// the same moment. Only the second lookup knows that content was gone, and has
// to ask for all of it although the tag serves the pinned digest.
func TestAnAnswerFromBeforeTheContentWasGoneIsNotReused(t *testing.T) {
	t.Parallel()

	registry := registrytest.New(t, "acme/web")
	index, platforms := registry.PushIndex("old", movedTag, "linux/amd64")
	registry.DeleteContent(platforms["linux/amd64"])
	resolver := resolverFor(registry)
	for _, wasGone := range []bool{false, true} {
		update := pinnedTo(index)
		update.WasGone = wasGone
		release, err := resolver.Resolve(t.Context(), update, upstream.PollAnswerAge)
		if err != nil || release.Content != facts.ContentMatches || (release.Gone != "") != wasGone {
			t.Errorf("was gone %t: content %q, gone %q, %v", wasGone, release.Content, release.Gone, err)
		}
	}
}

func TestManifestsThatProveNothing(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		manifest string
		want     outcome
	}{
		"not JSON":                     {"{", unreachable},
		"platform without a digest":    {`{"manifests":[{"platform":{"os":"linux"}}]}`, unsupported},
		"digest that leads elsewhere":  {`{"manifests":[{"digest":"../../../other"}]}`, unsupported},
		"as many platforms as allowed": {`{"manifests":[` + strings.Repeat(`{"digest":"`+digest+`"},`, 99) + `{"digest":"` + digest + `"}]}`, outcome{availability: facts.Available, content: facts.ContentDiffers}},
		"too many platforms":           {`{"manifests":[` + strings.Repeat(`{"digest":"`+digest+`"},`, 100) + `{"digest":"` + digest + `"}]}`, unsupported},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			registry := registrytest.New(t, "acme/web")
			pinned := registry.Push(test.manifest, movedTag)
			registry.Push(`{}`, movedTag)
			if got := describe(resolverFor(registry).Resolve(t.Context(), pinnedTo(pinned), upstream.PollAnswerAge)); got != test.want {
				t.Errorf("got %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestAPlatformWithoutANameIsCalledByItsDigest(t *testing.T) {
	t.Parallel()

	registry := registrytest.New(t, "acme/web")
	nameless := "sha256:" + strings.Repeat("c", 64)
	pinned := registry.Push(`{"manifests":[{"digest":"`+nameless+`"}]}`, movedTag)
	registry.Push(`{}`, movedTag)
	release, err := resolverFor(registry).Resolve(t.Context(), pinnedTo(pinned), upstream.PollAnswerAge)
	if err != nil || !strings.Contains(release.Gone, nameless) {
		t.Errorf("gone = %q, %v", release.Gone, err)
	}
}

func TestARegistryThatServesOtherContentForADigest(t *testing.T) {
	t.Parallel()

	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Docker-Content-Digest", digest)
		_, _ = io.WriteString(writer, "{}")
	}))
	t.Cleanup(server.Close)
	resolver := upstream.New(server.Client(), upstream.DockerHub, func() time.Time { return now })
	release, err := resolver.Resolve(t.Context(), pinnedTo("sha256:"+strings.Repeat("a", 64)), upstream.PollAnswerAge)
	if describe(release, err) != unreachable || !strings.Contains(err.Error(), "other content") {
		t.Errorf("release = %+v, %v", release, err)
	}
}

func TestOneAnonymousTokenServesAWholeLookup(t *testing.T) {
	t.Parallel()

	registry := registrytest.New(t, "acme/web")
	index, _ := registry.PushIndex("old", movedTag, "linux/amd64", "linux/arm64")
	registry.Push(`{}`, movedTag)
	tokens := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.URL.Path == "/token":
			tokens++
			_, _ = io.WriteString(writer, `{"token":"anonymous"}`)
		case request.Header.Get("Authorization") != "Bearer anonymous":
			writer.Header().Set("WWW-Authenticate", `Bearer realm="https://`+registrytest.Host+`/token",service="registry"`)
			writer.WriteHeader(http.StatusUnauthorized)
		default:
			registry.ServeHTTP(writer, request)
		}
	}))
	t.Cleanup(server.Close)
	resolver := upstream.New(server.Client(), upstream.DockerHub, func() time.Time { return now })
	release, err := resolver.Resolve(t.Context(), pinnedTo(index), upstream.PollAnswerAge)
	if err != nil || release.Content != facts.ContentDiffers || release.Gone != "" || tokens != 1 {
		t.Errorf("release = %+v after %d tokens, %v", release, tokens, err)
	}
}
