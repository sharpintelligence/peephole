package upstream_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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
		clock := now
		resolver := upstream.New(registry.Client(), "https://"+registrytest.Host, func() time.Time { return clock })
		release, err := resolver.Resolve(t.Context(), update, time.Hour)
		if release.TagsListed || release.TagsUnlisted == "" || release.Availability != facts.Available || release.Content != facts.ContentMatches || (err != nil) != failed {
			t.Errorf("%d: %+v, %v", status, release, err)
		}
		registry.Fail(registrytest.TagsPath, 0)
		if again, err := resolver.Resolve(t.Context(), update, time.Hour); err != nil || again.TagsListed {
			t.Errorf("%d: asked again at once: %+v, %v", status, again, err)
		}
		clock = clock.Add(time.Hour)
		if later, err := resolver.Resolve(t.Context(), update, time.Hour); err != nil || !later.TagsListed || len(later.Newer) != 1 {
			t.Errorf("%d: not asked again later: %+v, %v", status, later, err)
		}
	}
}

// lister serves one image with any tag, and a list of tags of its own.
func lister(t *testing.T, list http.HandlerFunc) (*upstream.Resolver, facts.Update) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.Contains(request.URL.Path, "/manifests/") {
			writer.Header().Set("Docker-Content-Digest", digest)
			return
		}
		list(writer, request)
	}))
	t.Cleanup(server.Close)
	return upstream.New(server.Client(), server.URL, time.Now), facts.Update{Datasource: facts.Container, Package: strings.TrimPrefix(server.URL, "https://") + "/acme/web", NewVersion: "1.2.3", NewDigest: digest}
}

func TestOnlyACompleteListCounts(t *testing.T) {
	t.Parallel()

	const more = `</v2/acme/web/tags/list?last=x>; rel="next"`
	newer := make([]string, 501)
	for index := range newer {
		newer[index] = fmt.Sprintf(`"1.2.%d"`, index+4)
	}
	for name, test := range map[string]struct {
		link, body, why string
		atMost          int32
	}{
		"complete":              {"", `{"tags": ["1.2.3"]}`, "", 1},
		"empty object":          {"", `{}`, "no usable list", 1},
		"null":                  {"", `{"tags": null}`, "no usable list", 1},
		"errors":                {"", `{"errors": [{"code": "DENIED"}]}`, "no usable list", 1},
		"errors beside a list":  {"", `{"tags": ["1.2.3"], "errors": [{"code": "UNKNOWN"}]}`, "no usable list", 1},
		"no JSON":               {"", `<html>`, "no usable list", 1},
		"no address":            {`<%zz>; rel="next"`, `{"tags": ["1.2.3"]}`, "no usable list", 1},
		"empty":                 {"", `{"tags": []}`, "lacks the tag", 1},
		"without the served":    {"", `{"tags": ["1.2.2", "1.2.4", "1.2.3-alpine"]}`, "lacks the tag", 1},
		"never ends":            {more, `{"tags": ["1.2.3"]}`, "too long", 400},
		"too many tags":         {more, `{"tags": ["1.2.3"` + strings.Repeat(`,"a"`, 60_000) + `]}`, "too long", 2},
		"too many bytes":        {"", `{"tags": ["1.2.3", "` + strings.Repeat("a", 17<<20) + `"]}`, "too long", 1},
		"bytes over many pages": {more, `{"tags": ["1.2.3", "` + strings.Repeat("a", 3<<20) + `"]}`, "too long", 6},
		"too many newer ones":   {"", `{"tags": ["1.2.3",` + strings.Join(newer, ",") + `]}`, "too many newer", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var requests atomic.Int32
			resolver, update := lister(t, func(writer http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				writer.Header().Set("Link", test.link)
				_, _ = io.WriteString(writer, test.body)
			})
			release, _ := resolver.Resolve(t.Context(), update, 0)
			if release.Availability != facts.Available || release.TagsListed != (test.why == "") || !strings.Contains(release.TagsUnlisted, test.why) || len(release.Newer) != 0 || requests.Load() > test.atMost {
				t.Errorf("%+v after %d requests", release, requests.Load())
			}
		})
	}
}

func TestAMirrorIsNotAskedForItsList(t *testing.T) {
	t.Parallel()

	var listed atomic.Int32
	client := &http.Client{Transport: transport(func(request *http.Request) *http.Response {
		if strings.HasSuffix(request.URL.Path, "/tags/list") {
			listed.Add(1)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Docker-Content-Digest": {digest}}, Body: io.NopCloser(strings.NewReader(`{"tags": ["1.2.3"]}`))}
	})}
	release, err := upstream.New(client, upstream.DockerHub, time.Now).Resolve(t.Context(), facts.Update{Datasource: facts.Container, Package: "mirror.gcr.io/library/postgres", NewVersion: "1.2.3", NewDigest: digest}, 0)
	if err != nil || release.TagsListed || !strings.Contains(release.TagsUnlisted, "mirror") || listed.Load() != 0 {
		t.Errorf("%+v after %d lists, %v", release, listed.Load(), err)
	}
}

type transport func(*http.Request) *http.Response

func (t transport) RoundTrip(request *http.Request) (*http.Response, error) {
	return t(request), nil
}

func TestASlowListLeavesTimeForTheRest(t *testing.T) {
	t.Parallel()

	resolver, update := lister(t, func(writer http.ResponseWriter, request *http.Request) {
		select {
		case <-request.Context().Done():
		case <-time.After(300 * time.Millisecond):
		}
		writer.Header().Set("Link", `</v2/acme/web/tags/list?last=x>; rel="next"`)
		_, _ = io.WriteString(writer, `{"tags": ["1.2.3"]}`)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	for _, image := range []string{"", "-second", "-third"} {
		named := update
		named.Package += image
		release, err := resolver.Resolve(ctx, named, time.Hour)
		if err == nil || errors.Is(ctx.Err(), context.DeadlineExceeded) || release.Availability != facts.Available || !strings.Contains(release.TagsUnlisted, "too long") {
			t.Errorf("%+v, %v, %v", release, err, ctx.Err())
		}
	}
	if release, err := resolver.Resolve(ctx, update, time.Hour); err != nil || release.TagsUnlisted == "" {
		t.Errorf("the failure is not remembered: %+v, %v", release, err)
	}
}

func TestAListThatEndsWithThePollSaysNothing(t *testing.T) {
	t.Parallel()

	ended, stop := context.WithCancel(t.Context())
	defer stop()
	resolver, update := lister(t, func(_ http.ResponseWriter, request *http.Request) {
		stop()
		<-request.Context().Done()
	})
	if release, err := resolver.Resolve(ended, update, 0); !errors.Is(err, context.Canceled) || release.Availability == facts.Available {
		t.Errorf("%+v, %v", release, err)
	}
}

func TestOneListServesEveryTagOfAnImage(t *testing.T) {
	t.Parallel()

	clock := now
	var lists atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Docker-Content-Digest", digest)
		if strings.HasSuffix(request.URL.Path, "/tags/list") {
			lists.Add(1)
			_, _ = io.WriteString(writer, `{"tags": ["1.2.3", "1.3.3", "1.3.4"]}`)
		}
	}))
	t.Cleanup(server.Close)
	resolver := upstream.New(server.Client(), server.URL, func() time.Time { return clock })
	for _, step := range []struct {
		wait         time.Duration
		image, tag   string
		maxAge       time.Duration
		newer        int
		lists        int32
		asked, dated time.Duration
	}{
		{0, "/acme/web", "1.2.3", time.Hour, 0, 1, 0, 0},
		{4 * time.Minute, "/acme/web", "1.3.3", time.Hour, 1, 1, 4 * time.Minute, 0},
		{0, "/acme/api", "1.3.3", time.Hour, 1, 2, 4 * time.Minute, 4 * time.Minute},
		{0, "/acme/web", "1.3.4", upstream.MergeAnswerAge, 0, 3, 4 * time.Minute, 4 * time.Minute},
		{time.Minute, "/acme/web", "1.3.3", 6 * time.Minute, 1, 3, 4 * time.Minute, 0},
		{time.Minute, "/acme/web", "1.3.3", 6 * time.Minute, 1, 3, 6 * time.Minute, 4 * time.Minute},
		{5 * time.Minute, "/acme/web", "1.2.3", time.Minute, 0, 4, 11 * time.Minute, 11 * time.Minute},
	} {
		clock = clock.Add(step.wait)
		update := facts.Update{Datasource: facts.Container, Package: strings.TrimPrefix(server.URL, "https://") + step.image, NewVersion: step.tag, NewDigest: digest}
		release, err := resolver.Resolve(t.Context(), update, step.maxAge)
		if err != nil || !release.TagsListed || len(release.Newer) != step.newer || lists.Load() != step.lists {
			t.Errorf("%+v: %+v after %d lists, %v", step, release, lists.Load(), err)
		}
		if asked, dated := release.CheckedAt.Sub(now), release.TagsListedAt.Sub(now); asked != step.asked || dated != step.dated {
			t.Errorf("%+v: the digest was asked for after %v, and the list is from %v", step, asked, dated)
		}
	}
}

func TestTheUploadOfANewerReleaseDatesIt(t *testing.T) {
	t.Parallel()

	recorded, err := os.ReadFile(filepath.Join("testdata", "tags-with-upload-times.json"))
	if err != nil {
		t.Fatal(err)
	}
	received := time.Date(2026, 12, 17, 17, 27, 4, 48_000_000, time.UTC)
	for registry, dated := range map[string]bool{"registry.k8s.io": true, "gcr.io": true, "eu.gcr.io": true, "us-central1-docker.pkg.dev": true, "registry.example": false, "pkg.dev.example": false} {
		t.Run(registry, func(t *testing.T) {
			t.Parallel()

			var pages atomic.Int32
			client := &http.Client{Transport: transport(func(request *http.Request) *http.Response {
				answer := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Docker-Content-Digest": {digest}}, Body: io.NopCloser(strings.NewReader(""))}
				if strings.HasSuffix(request.URL.Path, "/tags/list") {
					if pages.Add(1) == 1 {
						answer.Header.Set("Link", `</v2/acme/controller/tags/list?last=v1.0.9>; rel="next"`)
					}
					answer.Body = io.NopCloser(strings.NewReader(string(recorded)))
				}
				return answer
			})}
			update := facts.Update{Datasource: facts.Container, Package: registry + "/acme/controller", NewVersion: "v1.0.14", NewDigest: digest}
			release, err := upstream.New(client, upstream.DockerHub, time.Now).Resolve(t.Context(), update, 0)
			if err != nil || len(release.Newer) != 1 || release.Newer[0].Version != "v1.0.15" {
				t.Fatalf("%+v, %v", release, err)
			}
			if since := release.Newer[0].Since(); since.Equal(received) != dated || !dated && !since.IsZero() {
				t.Errorf("dated %v", since)
			}
		})
	}
}

func TestAnUploadThatIsNotClearDatesNothing(t *testing.T) {
	t.Parallel()

	for name, manifest := range map[string]string{
		"no time":          `{"sha256:a": {"tag": ["1.2.4"]}}`,
		"before 1970":      `{"sha256:a": {"tag": ["1.2.4"], "timeUploadedMs": "-62135596800000"}}`,
		"not a number":     `{"sha256:a": {"tag": ["1.2.4"], "timeUploadedMs": "soon"}}`,
		"two contents":     `{"sha256:a": {"tag": ["1.2.4"], "timeUploadedMs": "1797528424048"}, "sha256:b": {"tag": ["1.2.4"], "timeUploadedMs": "1797528424048"}}`,
		"another tag only": `{"sha256:a": {"tag": ["1.2.5"], "timeUploadedMs": "1797528424048"}}`,
		"another form":     `[{"tag": ["1.2.4"], "timeUploadedMs": "1797528424048"}]`,
		"three contents":   `{"sha256:a": {"tag": ["1.2.4"], "timeUploadedMs": "1797528424048"}, "sha256:b": {"tag": ["1.2.4"], "timeUploadedMs": "1797528424048"}, "sha256:c": {"tag": ["1.2.4"], "timeUploadedMs": "1797528424048"}}`,
		"a number":         `{"sha256:a": {"tag": ["1.2.4"], "timeUploadedMs": 1797528424048}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := &http.Client{Transport: transport(func(request *http.Request) *http.Response {
				body := ""
				if strings.HasSuffix(request.URL.Path, "/tags/list") {
					body = `{"tags": ["1.2.3", "1.2.4"], "manifest": ` + manifest + `}`
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Docker-Content-Digest": {digest}}, Body: io.NopCloser(strings.NewReader(body))}
			})}
			update := facts.Update{Datasource: facts.Container, Package: "gcr.io/acme/web", NewVersion: "1.2.3", NewDigest: digest}
			release, err := upstream.New(client, upstream.DockerHub, time.Now).Resolve(t.Context(), update, 0)
			if err != nil || !release.TagsListed || len(release.Newer) != 1 || !release.Newer[0].Since().IsZero() {
				t.Errorf("%+v, %v", release, err)
			}
		})
	}
}
