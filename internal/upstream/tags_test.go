package upstream_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/upstream"
	"github.com/sharpintelligence/peephole/internal/upstream/registrytest"
)

func TestNewerReleasesOfTheLineAreFound(t *testing.T) {
	t.Parallel()

	registry := registrytest.New(t, "acme/web")
	pinned := registry.Push("{}", "1.2.3", "1.2", "latest", "v1.2.9")
	registry.Push("other", "1.2.4", "1.2.10", "1.3.0", "1.2.11-alpine", "1.2.2")
	resolve := func(update facts.Update) (facts.Release, error) {
		return upstream.New(registry.Client(), "https://"+registrytest.Host, func() time.Time { return now }).Resolve(t.Context(), update, 0)
	}
	release, err := resolve(facts.Update{Datasource: facts.Container, Package: registrytest.Host + "/acme/web", NewVersion: "1.2.3", NewDigest: pinned})
	if err != nil || !release.TagsListed || len(release.Newer) != 2 || release.Newer[0].Version != "1.2.10" || release.Newer[1].Version != "1.2.4" {
		t.Errorf("release = %+v, %v", release, err)
	}
	moved, err := resolve(facts.Update{Datasource: facts.Container, Package: registrytest.Host + "/acme/web", NewVersion: "1.2.4", NewDigest: pinned})
	if err != nil || moved.Content != facts.ContentDiffers || len(moved.Newer) != 1 {
		t.Errorf("a tag that moved on: %+v, %v", moved, err)
	}
	registry.Push("two numbers", "18.6", "18.7", "3.25", "3.26", "3.26.0", "3.25.1")
	for tag, want := range map[string]struct {
		listed bool
		newer  string
	}{"1.2": {true, ""}, "latest": {false, ""}, "18.6": {true, "18.7"}, "3.25": {true, ""}} {
		release, err := resolve(facts.Update{Datasource: facts.Container, Package: registrytest.Host + "/acme/web", NewVersion: tag, NewDigest: pinned})
		newest := ""
		if len(release.Newer) > 0 {
			newest = release.Newer[0].Version
		}
		if err != nil || release.TagsListed != want.listed || newest != want.newer {
			t.Errorf("%s: %+v, %v", tag, release, err)
		}
	}
}

func TestTagsThatCannotBeListed(t *testing.T) {
	t.Parallel()

	for status, failed := range map[int]bool{http.StatusNotFound: false, http.StatusForbidden: false, http.StatusInternalServerError: true} {
		registry := registrytest.New(t, "acme/web")
		update := facts.Update{Datasource: facts.Container, Package: registrytest.Host + "/acme/web", NewVersion: "1.2.3", NewDigest: registry.Push("pinned", "1.2.3")}
		registry.Push("other", "1.2.4")
		registry.Fail(registrytest.TagsPath, status)
		resolver := upstream.New(registry.Client(), "https://"+registrytest.Host, func() time.Time { return now })
		release, err := resolver.Resolve(t.Context(), update, time.Hour)
		if release.TagsListed || release.Availability != facts.Available || release.Content != facts.ContentMatches || (err != nil) != failed {
			t.Errorf("%d: %+v, %v", status, release, err)
		}
		registry.Fail(registrytest.TagsPath, 0)
		if again, err := resolver.Resolve(t.Context(), update, time.Hour); err != nil || again.TagsListed != failed {
			t.Errorf("%d: after a failure that passes the registry is asked again = %t, %v", status, again.TagsListed, err)
		}
	}
}

func TestStrangeListsOfTags(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ link, body string }{
		"never ends":     {`</v2/acme/web/tags/list?last=x>; rel="next"`, `{"tags": ["1.2.4"]}`},
		"no JSON":        {"", `<html>`},
		"no address":     {`<%zz>; rel="next"`, `{"tags": []}`},
		"another server": {`<https://other.invalid/v2/acme/web/tags/list?last=x>; rel="next"`, `{"tags": []}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			requests := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if strings.Contains(request.URL.Path, "/manifests/") {
					writer.Header().Set("Docker-Content-Digest", digest)
					return
				}
				requests++
				writer.Header().Set("Link", test.link)
				_, _ = io.WriteString(writer, test.body)
			}))
			t.Cleanup(server.Close)
			update := facts.Update{Datasource: facts.Container, Package: strings.TrimPrefix(server.URL, "https://") + "/acme/web", NewVersion: "1.2.3", NewDigest: digest}
			release, err := upstream.New(server.Client(), server.URL, time.Now).Resolve(t.Context(), update, 0)
			if release.TagsListed || len(release.Newer) != 0 || requests > 200 || (err != nil) != (name == "no JSON") {
				t.Errorf("%+v after %d requests, %v", release, requests, fmt.Sprint(err))
			}
		})
	}
}
