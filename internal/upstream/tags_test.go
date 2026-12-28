package upstream_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
	registry.Push(`{"layers":["other"]}`, "1.2.4", "1.2.10", "1.3.0", "1.2.11-alpine", "1.2.2")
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
	}{"1.2": {true, "1.2.10"}, "latest": {false, ""}, "18.6": {true, "18.7"}, "3.25": {true, ""}} {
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

func TestAReleaseThatWentOnWithOtherNumbersInTheSuffixIsNewer(t *testing.T) {
	t.Parallel()

	const current = "1.2.3-alpine3.22"
	for name, test := range map[string]struct {
		current  string
		same     []string
		tags     []string
		ofLine   []string
		others   []string
		remember []string
		apart    string
	}{
		"the line ended": {
			current, nil,
			[]string{"1.2.2-alpine3.22", "1.2.4-alpine3.23", "1.2.3-alpine3.23", "1.2.4-alpine3.24", "1.2.5-alpine3.24", "1.2.4", "1.2.4-slim", "1.3.0-alpine3.23"},
			nil,
			[]string{"1.2.5-alpine3.24", "1.2.4-alpine3.23", "1.2.4-alpine3.24"},
			[]string{"1.2.2-alpine3.22", "1.2.3-alpine3.22", "1.2.3-alpine3.23", "1.2.4-alpine3.23", "1.2.4-alpine3.24", "1.2.5-alpine3.24"},
			"",
		},
		"the line goes on, and another goes further": {
			current, nil,
			[]string{"1.2.4-alpine3.22", "1.2.4-alpine3.23", "1.2.5-alpine3.23", "1.2.5-alpine3.21"},
			[]string{"1.2.4-alpine3.22"},
			[]string{"1.2.5-alpine3.23"},
			[]string{"1.2.3-alpine3.22", "1.2.4-alpine3.22", "1.2.4-alpine3.23", "1.2.5-alpine3.23"},
			"",
		},
		"the line has every release": {
			current, nil,
			[]string{"1.2.4-alpine3.22", "1.2.4-alpine3.23", "1.2.3-alpine3.23"},
			[]string{"1.2.4-alpine3.22"},
			nil,
			[]string{"1.2.3-alpine3.22", "1.2.4-alpine3.22"},
			"",
		},
		"a later build of the same release": {
			"v1.30.14-k3s1", nil,
			[]string{"v1.30.13-k3s1", "v1.30.14-k3s2", "v1.30.13-k3s2", "v1.30.14-k3s1-amd64", "v1.30.14-k3s2-amd64", "v1.30.14-rc1-k3s2"},
			nil,
			[]string{"v1.30.14-k3s2"},
			[]string{"v1.30.13-k3s1", "v1.30.13-k3s2", "v1.30.14-k3s1", "v1.30.14-k3s2"},
			"",
		},
		"two numbers": {
			"17.10-alpine3.22", nil,
			[]string{"17.9-alpine3.22", "17.11-alpine3.23", "18.0-alpine3.23", "17.11"},
			nil,
			[]string{"17.11-alpine3.23"},
			[]string{"17.10-alpine3.22", "17.11-alpine3.23", "17.9-alpine3.22"},
			"",
		},
		"two numbers that move with their longer release": {
			"3.12-alpine3.22",
			[]string{"3.12.4-alpine3.22"},
			[]string{"3.13-alpine3.23", "3.13-alpine3.22"},
			nil, nil,
			[]string{"3.12-alpine3.22", "3.13-alpine3.22"},
			"",
		},
		"two numbers beside a higher tag that moves": {
			"3.12-alpine3.22", nil,
			[]string{"3.13-alpine3.23", "3.13.1-alpine3.23", "3.14-alpine3.23", "3.11-alpine3.22"},
			nil,
			[]string{"3.14-alpine3.23"},
			[]string{"3.11-alpine3.22", "3.12-alpine3.22", "3.13-alpine3.23", "3.14-alpine3.23"},
			"",
		},
		"two numbers apart from their longer release": {
			"3.12-alpine3.22", nil,
			[]string{"3.12.4-alpine3.22", "3.13-alpine3.23", "3.14-alpine3.23", "3.13-alpine3.22"},
			[]string{"3.13-alpine3.22", "3.12.4-alpine3.22"},
			nil,
			[]string{"3.12-alpine3.22", "3.12.4-alpine3.22", "3.13-alpine3.22"},
			"3.12.4-alpine3.22",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			registry := registrytest.New(t, "acme/web")
			pinned := registry.Push("{}", append(test.same, test.current)...)
			registry.Push(`{"layers":["other"]}`, test.tags...)
			resolver := upstream.New(registry.Client(), "https://"+registrytest.Host, func() time.Time { return now })
			release, err := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.Container, Package: registrytest.Host + "/acme/web", NewVersion: test.current, NewDigest: pinned}, 0)
			ofLine, others := inAndBesideTheLine(t, release)
			if err != nil || !slices.Equal(ofLine, test.ofLine) || !slices.Equal(others, test.others) || !release.TagsListed || release.ApartFrom != test.apart {
				t.Errorf("of the line %v, with other numbers %v, %+v, %v", ofLine, others, release, err)
			}
			if slices.Sort(release.LineTags); !slices.Equal(release.LineTags, test.remember) {
				t.Errorf("the tags to remember are %v", release.LineTags)
			}
		})
	}
}

// inAndBesideTheLine names the newer releases of the line and those with
// other numbers in the suffix, which have to stand behind them.
func inAndBesideTheLine(t *testing.T, release facts.Release) (ofLine, others []string) {
	t.Helper()
	for _, newer := range release.Newer {
		switch {
		case newer.OtherSuffix:
			others = append(others, newer.Version)
		case len(others) > 0:
			t.Errorf("%s of the line stands behind %v", newer.Version, others)
		default:
			ofLine = append(ofLine, newer.Version)
		}
	}
	return ofLine, others
}

func TestReleasesWithOtherNumbersInTheSuffixCountAsNewerOnes(t *testing.T) {
	t.Parallel()

	const ofLine = 300
	for others, unlisted := range map[int]string{200: "", 201: "too many newer"} {
		tags := []string{`"1.2.3-alpine3.22"`}
		for index := range ofLine {
			tags = append(tags, fmt.Sprintf(`"1.2.%d-alpine3.22"`, index+4))
		}
		for index := range others {
			tags = append(tags, fmt.Sprintf(`"1.2.999-alpine3.%d"`, index+23))
		}
		resolver, update := lister(t, func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, `{"tags": [`+strings.Join(tags, ",")+`]}`)
		})
		update.NewVersion = "1.2.3-alpine3.22"
		release, _ := resolver.Resolve(t.Context(), update, 0)
		inLine, beside := inAndBesideTheLine(t, release)
		if listed := unlisted == ""; release.TagsListed != listed || !strings.Contains(release.TagsUnlisted, unlisted) || listed != (len(inLine) == ofLine && len(beside) == others) || listed != (len(release.LineTags) == 1+ofLine+others) {
			t.Errorf("%d with other numbers: listed = %t, because %q, %d and %d newer, %d to remember", others, release.TagsListed, release.TagsUnlisted, len(inLine), len(beside), len(release.LineTags))
		}
	}
	resolver, update := lister(t, func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(writer, `{"tags": ["1.2.2-alpine3.22", "1.2.4-alpine3.23"]}`)
	})
	update.NewVersion = "1.2.3-alpine3.22"
	if release, _ := resolver.Resolve(t.Context(), update, 0); release.TagsListed || !strings.Contains(release.TagsUnlisted, "lacks the tag") || len(release.Newer) != 0 || release.LineTags != nil {
		t.Errorf("a list without the served tag: %+v", release)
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
		if release.TagsListed || release.TagsUnlisted == "" || release.Availability != facts.Available || release.Content != facts.ContentMatches || (err != nil) != failed || (release.ListFailure != "") != failed {
			t.Errorf("%d: %+v, %v", status, release, err)
		}
		registry.Fail(registrytest.TagsPath, 0)
		if again, err := resolver.Resolve(t.Context(), update, time.Hour); err != nil || again.TagsListed || (again.ListFailure != "") != failed {
			t.Errorf("%d: asked again at once: %+v, %v", status, again, err)
		}
		clock = clock.Add(time.Hour)
		if later, err := resolver.Resolve(t.Context(), update, time.Hour); err != nil || !later.TagsListed || len(later.Newer) != 1 || later.ListFailure != "" {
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

// pushIndex stores an index whose entries are pairs of a platform and the digest of its manifest.
func pushIndex(registry *registrytest.Registry, tag string, entries ...[2]string) string {
	type platform struct {
		System       string `json:"os"`
		Architecture string `json:"architecture"`
	}
	type entry struct {
		Digest   string   `json:"digest"`
		Platform platform `json:"platform"`
	}
	var manifests []entry
	for _, pair := range entries {
		system, architecture, _ := strings.Cut(pair[0], "/")
		manifests = append(manifests, entry{pair[1], platform{system, architecture}})
	}
	index, err := json.Marshal(map[string]any{"manifests": manifests})
	if err != nil {
		panic(err)
	}
	return registry.Push(string(index), tag)
}

func TestATagOfTwoNumbersMovesOnlyWithTheContentOfItsLongerRelease(t *testing.T) {
	t.Parallel()

	const (
		short, longer = "3.10", "3.10.2"
		attestation   = "unknown/unknown"
	)
	type story struct {
		*registrytest.Registry
		amd, arm, riscv, signedOnce, signedAgain string
	}
	apart := []string{"3.11", "3.10.2", "3.10.1"}
	compared := func(digests ...string) []string {
		asked := []string{"HEAD " + short, "HEAD " + longer}
		for _, digest := range digests {
			asked = append(asked, "GET "+digest)
		}
		return asked
	}
	for name, test := range map[string]struct {
		push     func(story) []string
		newer    []string
		unlisted string
		failed   bool
	}{
		"the same digest": {func(s story) []string {
			s.Push(`{"layers":["new"]}`, short, longer)
			return compared()
		}, nil, "", false},
		"the same platforms in another index": {func(s story) []string {
			return compared(
				pushIndex(s.Registry, short, [2]string{"linux/amd64", s.amd}, [2]string{attestation, s.signedOnce}, [2]string{"linux/arm64", s.arm}),
				pushIndex(s.Registry, longer, [2]string{"linux/arm64", s.arm}, [2]string{"linux/amd64", s.amd}, [2]string{attestation, s.signedAgain}))
		}, nil, "", false},
		"one platform more than the longer tag": {func(s story) []string {
			return compared(
				pushIndex(s.Registry, short, [2]string{"linux/amd64", s.amd}, [2]string{"linux/arm64", s.arm}, [2]string{"linux/riscv64", s.riscv}, [2]string{attestation, s.signedOnce}),
				pushIndex(s.Registry, longer, [2]string{"linux/amd64", s.amd}, [2]string{"linux/arm64", s.arm}))
		}, nil, "", false},
		"one platform fewer than the longer tag": {func(s story) []string {
			return compared(
				pushIndex(s.Registry, short, [2]string{"linux/amd64", s.amd}, [2]string{"linux/arm64", s.arm}),
				pushIndex(s.Registry, longer, [2]string{"linux/amd64", s.amd}, [2]string{"linux/arm64", s.arm}, [2]string{"linux/riscv64", s.riscv}))
		}, apart, "", false},
		"other content for one platform": {func(s story) []string {
			return compared(
				pushIndex(s.Registry, short, [2]string{"linux/amd64", s.amd}, [2]string{"linux/arm64", s.arm}),
				pushIndex(s.Registry, longer, [2]string{"linux/amd64", s.amd}, [2]string{"linux/arm64", s.riscv}))
		}, apart, "", false},
		"other content for every platform": {func(s story) []string {
			old, _ := s.PushIndex("old", short, "linux/amd64", "linux/arm64")
			fixed, _ := s.PushIndex("fixed", longer, "linux/amd64", "linux/arm64")
			return compared(old, fixed)
		}, apart, "", false},
		"the same content for another platform": {func(s story) []string {
			return compared(
				pushIndex(s.Registry, short, [2]string{"linux/amd64", s.amd}),
				pushIndex(s.Registry, longer, [2]string{"linux/arm64", s.amd}))
		}, apart, "", false},
		"only attestations": {func(s story) []string {
			return compared(
				pushIndex(s.Registry, short, [2]string{attestation, s.signedOnce}),
				pushIndex(s.Registry, longer, [2]string{attestation, s.signedOnce}, [2]string{attestation, s.signedAgain}))
		}, apart, "", false},
		"two images for one platform": {func(s story) []string {
			return compared(s.Push(`{"layers":["old"]}`, short), s.Push(`{"layers":["fixed"]}`, longer))
		}, apart, "", false},
		"one platform of the index of the longer tag": {func(s story) []string {
			s.Push(`{"layers":["amd"]}`, short)
			pushIndex(s.Registry, longer, [2]string{"linux/amd64", s.amd})
			return nil
		}, apart, "", false},
		"the index of one platform that the longer tag is": {func(s story) []string {
			pushIndex(s.Registry, short, [2]string{"linux/amd64", s.amd})
			s.Push(`{"layers":["amd"]}`, longer)
			return nil
		}, apart, "", false},
		"a longer tag that the registry does not serve": {func(s story) []string {
			s.Push(`{"layers":["new"]}`, short, longer)
			s.Fail(longer, http.StatusNotFound)
			return compared()
		}, nil, "names a tag that the registry does not serve", false},
		"a longer tag that needs a login": {func(s story) []string {
			s.Push(`{"layers":["new"]}`, short, longer)
			s.Fail(longer, http.StatusForbidden)
			return compared()
		}, nil, "does not let the content", false},
		"a longer tag that fails": {func(s story) []string {
			s.Push(`{"layers":["new"]}`, short, longer)
			s.Fail(longer, http.StatusInternalServerError)
			return compared()
		}, nil, "", true},
		"content that is gone": {func(s story) []string {
			old, _ := s.PushIndex("old", short, "linux/amd64")
			s.PushIndex("fixed", longer, "linux/amd64")
			s.Fail(old, http.StatusNotFound)
			return compared(old)
		}, nil, "does not let the content", false},
		"more platforms than anybody builds": {func(s story) []string {
			many := make([][2]string, 101)
			for index := range many {
				many[index] = [2]string{fmt.Sprintf("linux/cpu%d", index), s.amd}
			}
			old := pushIndex(s.Registry, short, [2]string{"linux/amd64", s.amd})
			return compared(old, pushIndex(s.Registry, longer, many...))
		}, nil, "does not let the content", false},
		"an index that is no JSON": {func(s story) []string {
			old := pushIndex(s.Registry, short, [2]string{"linux/amd64", s.amd})
			return compared(old, s.Push("<html>", longer))
		}, nil, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			registry := registrytest.New(t, "acme/web")
			told := story{Registry: registry}
			told.amd, told.arm, told.riscv = registry.Push(`{"layers":["amd"]}`), registry.Push(`{"layers":["arm"]}`), registry.Push(`{"layers":["riscv"]}`)
			told.signedOnce, told.signedAgain = registry.Push(`{"layers":["signed once"]}`), registry.Push(`{"layers":["signed again"]}`)
			registry.Push(`{"layers":["others"]}`, "3.9", "3.10.1", "3.11", "3.11.4", "3.10.3-alpine")
			asked := test.push(told)
			resolver := upstream.New(registry.Client(), "https://"+registrytest.Host, func() time.Time { return now })
			release, err := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.Container, Package: registrytest.Host + "/acme/web", NewVersion: short}, 0)
			var newer []string
			for _, tag := range release.Newer {
				newer = append(newer, tag.Version)
			}
			isApart := len(test.newer) > 0
			if !slices.Equal(newer, test.newer) || (release.ApartFrom == longer) != isApart || release.ApartFrom != "" && !isApart {
				t.Errorf("newer = %v, apart from %q", newer, release.ApartFrom)
			}
			if (err != nil) != test.failed || test.failed != (release.Availability == facts.Unreachable) {
				t.Errorf("%+v, %v", release, err)
			}
			if release.TagsListed != (test.unlisted == "" && !test.failed) || !strings.Contains(release.TagsUnlisted, test.unlisted) || release.TagsUnlisted != "" && test.unlisted == "" {
				t.Errorf("listed = %t, because %q", release.TagsListed, release.TagsUnlisted)
			}
			if slices.Contains(release.LineTags, "3.10.1") != isApart || slices.Contains(release.LineTags, "3.11") != release.TagsListed || slices.Contains(release.LineTags, "3.11.4") {
				t.Errorf("the tags to remember are %v", release.LineTags)
			}
			if made := registry.Requests(); asked != nil && !slices.Equal(made, asked) {
				t.Errorf("requests = %v, want %v", made, asked)
			}
		})
	}
}

// TestATagOfTwoNumbersMovesOnlyWithTheContentOfTheHighestTagThatAddsNumbers
// has tags of two public images whose builds add two numbers or more to a tag
// of two. With the same content the answer is the one that the list alone gave
// before, for one request more.
func TestATagOfTwoNumbersMovesOnlyWithTheContentOfTheHighestTagThatAddsNumbers(t *testing.T) {
	t.Parallel()

	const old, built = `{"layers":["old"]}`, `{"layers":["built"]}`
	type story struct {
		*registrytest.Registry
		short, longer   string
		amd, arm, riscv string
	}
	same := func(s story) (string, string) {
		digest := s.Push(built, s.short, s.longer)
		return digest, digest
	}
	different := func(s story) (string, string) {
		return s.Push(old, s.short), s.Push(built, s.longer)
	}
	answering := func(status int) func(story) (string, string) {
		return func(s story) (string, string) {
			s.Fail(s.longer, status)
			return same(s)
		}
	}
	distribution := []string{"9.7", "9.7.20251123", "9.8-ubi", "9.9", "9.9.20261112.0"}
	runtime := []string{"3.12.2025.01.13.14-arm64", "3.12.2026.09.30.01-x86_64", "3.13", "3.13.2026.09.28.23", "3.14", "3.15"}
	for name, test := range map[string]struct {
		short, longer string
		others        []string
		push          func(story) (string, string)
		newer         []string
		remembered    bool
		unlisted      string
		failed        bool
	}{
		"the same digest":                           {"9.8", "9.8.20260525.0", distribution, same, nil, false, "", false},
		"other content":                             {"9.8", "9.8.20260525.0", distribution, different, []string{"9.9", "9.8.20260525.0"}, true, "", false},
		"the same digest, leading zeros":            {"3.12", "3.12.2026.09.29.02", runtime, same, nil, false, "", false},
		"other content, leading zeros":              {"3.12", "3.12.2026.09.29.02", runtime, different, []string{"3.15", "3.14", "3.13"}, false, "", false},
		"the same digest, the same suffix":          {"9.8-minimal", "9.8.20260525.0-minimal", append([]string{"9.8", "9.8.20260601.0", "9.9-minimal"}, distribution...), same, nil, false, "", false},
		"other content, the same suffix":            {"9.8-minimal", "9.8.20260525.0-minimal", append([]string{"9.8", "9.8.20260601.0", "9.9-minimal"}, distribution...), different, []string{"9.9-minimal", "9.8.20260525.0-minimal"}, true, "", false},
		"other content than the highest of several": {"9.1", "9.1.20230215", []string{"9.1.20221123", "9.1.20221221", "9.0"}, different, []string{"9.1.20230215", "9.1.20221221", "9.1.20221123"}, true, "", false},
		"the highest of several":                    {"9.1", "9.1.20230215", []string{"9.1.20221123", "9.1.20221221", "9.0"}, same, nil, false, "", false},
		"every platform of the longer tag": {"9.8", "9.8.20260525.0", distribution, func(s story) (string, string) {
			return pushIndex(s.Registry, s.short, [2]string{"linux/amd64", s.amd}, [2]string{"linux/arm64", s.arm}, [2]string{"linux/riscv64", s.riscv}),
				pushIndex(s.Registry, s.longer, [2]string{"linux/amd64", s.amd}, [2]string{"linux/arm64", s.arm})
		}, nil, false, "", false},
		"a platform fewer than the longer tag": {"9.8", "9.8.20260525.0", distribution, func(s story) (string, string) {
			return pushIndex(s.Registry, s.short, [2]string{"linux/amd64", s.amd}),
				pushIndex(s.Registry, s.longer, [2]string{"linux/amd64", s.amd}, [2]string{"linux/arm64", s.arm})
		}, []string{"9.9", "9.8.20260525.0"}, true, "", false},
		"a longer tag that the registry does not serve": {"9.8", "9.8.20260525.0", distribution, answering(http.StatusNotFound), nil, false, "names a tag that the registry does not serve", false},
		"a longer tag that needs a login":               {"3.12", "3.12.2026.09.29.02", runtime, answering(http.StatusForbidden), nil, false, "does not let the content", false},
		"a longer tag that fails":                       {"9.8", "9.8.20260525.0", distribution, answering(http.StatusInternalServerError), nil, false, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			registry := registrytest.New(t, "acme/web")
			told := story{Registry: registry, short: test.short, longer: test.longer}
			told.amd, told.arm, told.riscv = registry.Push(`{"layers":["amd"]}`), registry.Push(`{"layers":["arm"]}`), registry.Push(`{"layers":["riscv"]}`)
			registry.Push(`{"layers":["others"]}`, test.others...)
			asked := []string{"HEAD " + test.short, "HEAD " + test.longer}
			if served, compared := test.push(told); served != compared {
				asked = append(asked, "GET "+served, "GET "+compared)
			}
			resolver := upstream.New(registry.Client(), "https://"+registrytest.Host, func() time.Time { return now })
			release, err := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.Container, Package: registrytest.Host + "/acme/web", NewVersion: test.short}, 0)
			var newer []string
			for _, tag := range release.Newer {
				newer = append(newer, tag.Version)
			}
			apart := ""
			if len(test.newer) > 0 {
				apart = test.longer
			}
			if !slices.Equal(newer, test.newer) || release.ApartFrom != apart {
				t.Errorf("newer = %v, apart from %q", newer, release.ApartFrom)
			}
			if (err != nil) != test.failed || test.failed != (release.Availability != facts.Available) {
				t.Errorf("%+v, %v", release, err)
			}
			if release.TagsListed != (test.unlisted == "" && !test.failed) || !strings.Contains(release.TagsUnlisted, test.unlisted) || release.TagsUnlisted != "" && test.unlisted == "" {
				t.Errorf("listed = %t, because %q", release.TagsListed, release.TagsUnlisted)
			}
			if slices.Contains(release.LineTags, test.longer) != test.remembered {
				t.Errorf("the tags to remember are %v", release.LineTags)
			}
			if made := registry.Requests(); !slices.Equal(made, asked) {
				t.Errorf("requests = %v, want %v", made, asked)
			}
		})
	}
}

// TestALongerTagThatIsWrittenDifferentlyIsNotComparedAndShowsNoMove has a
// publisher whose tags with a third number have a v in front or a word behind.
func TestALongerTagThatIsWrittenDifferentlyIsNotComparedAndShowsNoMove(t *testing.T) {
	t.Parallel()

	const short, old, fixed = "3.10", `{"layers":["old"]}`, `{"layers":["fixed"]}`
	for name, test := range map[string]struct {
		same, other []string
		newer       []string
		apart       string
		asked       []string
	}{
		"a v in front":                     {nil, []string{"v3.10.2", "3.11"}, []string{"3.11"}, "", []string{"HEAD 3.10"}},
		"a v in front, the same content":   {[]string{"v3.10.2"}, []string{"3.11"}, []string{"3.11"}, "", []string{"HEAD 3.10"}},
		"a pre-release":                    {nil, []string{"3.10.2-rc1", "3.11"}, []string{"3.11"}, "", []string{"HEAD 3.10"}},
		"no higher release":                {nil, []string{"v3.10.2", "3.10.2-rc1", "v3.11", "3.9"}, nil, "", []string{"HEAD 3.10"}},
		"beside one that is written alike": {[]string{"3.10.2"}, []string{"v3.10.3", "3.10.4-rc1", "3.11"}, nil, "", []string{"HEAD 3.10", "HEAD 3.10.2"}},
		"beside one with other content":    {nil, []string{"3.10.2", "v3.10.3", "3.10.4-rc1", "3.11"}, []string{"3.11", "3.10.2"}, "3.10.2", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			registry := registrytest.New(t, "acme/web")
			registry.Push(old, append(test.same, short)...)
			registry.Push(fixed, test.other...)
			resolver := upstream.New(registry.Client(), "https://"+registrytest.Host, func() time.Time { return now })
			release, err := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.Container, Package: registrytest.Host + "/acme/web", NewVersion: short}, 0)
			var newer []string
			for _, tag := range release.Newer {
				newer = append(newer, tag.Version)
			}
			if err != nil || !release.TagsListed || !slices.Equal(newer, test.newer) || release.ApartFrom != test.apart {
				t.Errorf("newer = %v, apart from %q: %+v, %v", newer, release.ApartFrom, release, err)
			}
			if made := registry.Requests(); test.asked != nil && !slices.Equal(made, test.asked) {
				t.Errorf("requests = %v, want %v", made, test.asked)
			}
			for _, asked := range registry.Requests() {
				if strings.Contains(asked, " v3.10") || strings.Contains(asked, "-rc1") {
					t.Errorf("asked for a tag that is written differently: %s", asked)
				}
			}
		})
	}
}

func TestTheHoldOfATagThatIsApartEndsWhenItServesTheLongerRelease(t *testing.T) {
	t.Parallel()

	registry := registrytest.New(t, "acme/web")
	const fixed = `{"layers":["fixed"]}`
	update := facts.Update{Datasource: facts.Container, Package: registrytest.Host + "/acme/web", NewVersion: "3.10"}
	old := registry.Push(`{"layers":["old"]}`, "3.10")
	registry.Push(fixed, "3.10.1")
	clock := now
	resolver := upstream.New(registry.Client(), "https://"+registrytest.Host, func() time.Time { return clock })
	for _, step := range []struct {
		name   string
		change func()
		wait   time.Duration
		apart  string
		asked  []string
	}{
		{"the release is out and the tag has not moved", func() {}, 0, "3.10.1", []string{"HEAD 3.10", "HEAD 3.10.1", "GET " + old, "GET " + registry.Push(fixed)}},
		{"asked again at once", func() {}, 0, "3.10.1", nil},
		{"the content is known", func() {}, upstream.PollAnswerAge, "3.10.1", []string{"HEAD 3.10", "HEAD 3.10.1", "HEAD " + old, "HEAD " + registry.Push(fixed)}},
		{"the tag has moved", func() { registry.Push(fixed, "3.10") }, upstream.PollAnswerAge, "", []string{"HEAD 3.10", "HEAD 3.10.1"}},
		{"another release is out", func() { registry.Push(`{"layers":["next"]}`, "3.10.2") }, upstream.PollAnswerAge, "3.10.2", []string{"HEAD 3.10", "HEAD 3.10.2", "HEAD " + registry.Push(fixed), "GET " + registry.Push(`{"layers":["next"]}`)}},
	} {
		step.change()
		clock = clock.Add(step.wait)
		release, err := resolver.Resolve(t.Context(), update, upstream.PollAnswerAge)
		if err != nil || !release.TagsListed || release.ApartFrom != step.apart || (len(release.Newer) > 0) != (step.apart != "") {
			t.Errorf("%s: %+v, %v", step.name, release, err)
		}
		if made := registry.Requests(); !slices.Equal(made, step.asked) {
			t.Errorf("%s: requests = %v, want %v", step.name, made, step.asked)
		}
	}
	if release, err := resolver.Resolve(t.Context(), update, upstream.MergeAnswerAge); err != nil || release.ApartFrom != "3.10.2" || len(registry.Requests()) != 4 {
		t.Errorf("before a merge: %+v, %v", release, err)
	}
}

func TestATagThatTheOperatorCallsMovingIsNotCompared(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		settled       string
		short, longer string
		availability  facts.Availability
	}{
		"the image is named":                           {"acme/web", "3.10", "3.10.2", facts.Available},
		"another image is named":                       {"acme/other", "3.10", "3.10.2", facts.Unreachable},
		"the image is named, its builds add numbers":   {"acme/web", "9.8", "9.8.20260525.0", facts.Available},
		"another one is named, its builds add numbers": {"acme/other", "9.8", "9.8.20260525.0", facts.Unreachable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			registry := registrytest.New(t, "acme/web")
			registry.Push(`{"layers":["new"]}`, test.short, test.longer, "9.9", "3.11")
			registry.Fail(test.longer, http.StatusInternalServerError)
			resolver := upstream.New(registry.Client(), "https://"+registrytest.Host, func() time.Time { return now }).WithMovingTags(func(update facts.Update) bool {
				return update.Package == registrytest.Host+"/"+test.settled
			})
			release, err := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.Container, Package: registrytest.Host + "/acme/web", NewVersion: test.short}, 0)
			settled := test.availability == facts.Available
			asked := []string{"HEAD " + test.short}
			if !settled {
				asked = append(asked, "HEAD "+test.longer)
			}
			if release.Availability != test.availability || (err == nil) != settled || release.TagsListed != settled || release.ApartFrom != "" {
				t.Errorf("%+v, %v", release, err)
			}
			if made := registry.Requests(); !slices.Equal(made, asked) {
				t.Errorf("requests = %v, want %v", made, asked)
			}
		})
	}
}

// answers is a registry that serves a list as it is written, and for each tag
// a manifest. A tag with an empty manifest gets no digest.
type answers struct {
	list      string
	manifests map[string]string

	mutex sync.Mutex
	asked []string
}

func (a *answers) RoundTrip(request *http.Request) (*http.Response, error) {
	answer := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(a.list))}
	_, reference, isManifest := strings.Cut(request.URL.Path, "/manifests/")
	if !isManifest {
		return answer, nil
	}
	a.mutex.Lock()
	a.asked = append(a.asked, reference)
	a.mutex.Unlock()
	for tag, manifest := range a.manifests {
		sum := sha256.Sum256([]byte(manifest))
		content := "sha256:" + hex.EncodeToString(sum[:])
		if reference != tag && reference != content {
			continue
		}
		if manifest != "" {
			answer.Header.Set("Docker-Content-Digest", content)
		}
		answer.Body = io.NopCloser(strings.NewReader(manifest))
		return answer, nil
	}
	answer.StatusCode = http.StatusNotFound
	return answer, nil
}

func TestWhatTheListSettlesNeedsNoContent(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ list, current string }{
		{"devcontainers-python", "3.12"},
		{"devcontainers-go", "1.22-bookworm"},
		{"postgres", "18.6"},
		{"pause", "3.10.1"},
	} {
		t.Run(test.list+" "+test.current, func(t *testing.T) {
			t.Parallel()

			registry := &answers{list: recordedList(t, test.list), manifests: map[string]string{test.current: "{}"}}
			update := facts.Update{Datasource: facts.Container, Package: "registry.example/acme/" + test.list, NewVersion: test.current}
			release, err := upstream.New(&http.Client{Transport: registry}, upstream.DockerHub, time.Now).Resolve(t.Context(), update, 0)
			if err != nil || !release.TagsListed || release.ApartFrom != "" || !slices.Equal(registry.asked, []string{test.current}) {
				t.Errorf("%+v after %v, %v", release, registry.asked, err)
			}
		})
	}
}

func recordedList(t *testing.T, name string) string {
	t.Helper()
	recorded, err := os.ReadFile(filepath.Join("..", "version", "testdata", name+".txt")) //nolint:gosec // a recorded list
	if err != nil {
		t.Fatal(err)
	}
	list, err := json.Marshal(map[string]any{"tags": strings.Fields(string(recorded))})
	if err != nil {
		t.Fatal(err)
	}
	return string(list)
}

// TestTheRecordedTagsThatAddNumbersAreCompared has every tag of two numbers in
// the recorded lists that the list alone settled before. Each is compared with
// one tag. With the same content nothing is newer, as before.
func TestTheRecordedTagsThatAddNumbersAreCompared(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ list, current, longer string }{
		{"lambda-python", "3.12", "3.12.2026.09.29.02"},
		{"lambda-python", "3.13", "3.13.2026.09.28.23"},
		{"lambda-python", "3.14", "3.14.2026.12.11.01"},
		{"rockylinux", "9.8", "9.8.20260525.0"},
		{"rockylinux", "9.8-minimal", "9.8.20260525.0-minimal"},
		{"rockylinux", "9.9", "9.9.20261112.0"},
		{"rockylinux", "9.9-minimal", "9.9.20261112.0-minimal"},
	} {
		for name, story := range map[string]struct {
			content  string
			unlisted string
		}{
			"the same content": {"{}", ""},
			"without a digest": {"", "does not let the content"},
		} {
			t.Run(test.list+" "+test.current+", "+name, func(t *testing.T) {
				t.Parallel()

				registry := &answers{list: recordedList(t, test.list), manifests: map[string]string{test.current: "{}", test.longer: story.content}}
				update := facts.Update{Datasource: facts.Container, Package: "registry.example/acme/" + test.list, NewVersion: test.current}
				release, err := upstream.New(&http.Client{Transport: registry}, upstream.DockerHub, time.Now).Resolve(t.Context(), update, 0)
				if err != nil || release.TagsListed != (story.unlisted == "") || !strings.Contains(release.TagsUnlisted, story.unlisted) || release.ApartFrom != "" || len(release.Newer) > 0 {
					t.Errorf("%+v, %v", release, err)
				}
				if !slices.Equal(registry.asked, []string{test.current, test.longer}) {
					t.Errorf("asked for %v", registry.asked)
				}
			})
		}
	}
}

func TestATagThatIsApartIsReadLikeAnyOther(t *testing.T) {
	t.Parallel()

	many := []string{`"3.10"`}
	for index := range 501 {
		many = append(many, fmt.Sprintf(`"3.10.%d"`, index))
	}
	const (
		uploaded = `{"tags": ["3.9", "3.10", "3.10.1", "3.10.2", "3.11"], "manifest": {"sha256:a": {"tag": ["3.10.2"], "timeUploadedMs": "1797528424048"}, "sha256:b": {"tag": ["3.11"], "timeUploadedMs": "1797528424048"}}}`
		old      = `{"layers":["old"]}`
		fixed    = `{"layers":["fixed"]}`
	)
	received := time.Date(2026, 12, 17, 17, 27, 4, 48_000_000, time.UTC)
	for name, test := range map[string]struct {
		registry, list string
		manifests      map[string]string
		newer          []string
		dated          int
		unlisted       string
	}{
		"dated by a registry of Google":   {"registry.k8s.io", uploaded, map[string]string{"3.10": old, "3.10.2": fixed}, []string{"3.11", "3.10.2", "3.10.1"}, 2, ""},
		"not dated by another":            {"registry.example", uploaded, map[string]string{"3.10": old, "3.10.2": fixed}, []string{"3.11", "3.10.2", "3.10.1"}, 0, ""},
		"too many newer ones":             {"registry.example", `{"tags": [` + strings.Join(many, ",") + `]}`, map[string]string{"3.10": old, "3.10.500": fixed}, nil, 0, "too many newer"},
		"many that it moves with":         {"registry.example", `{"tags": [` + strings.Join(many, ",") + `]}`, map[string]string{"3.10": old, "3.10.500": old}, nil, 0, ""},
		"a longer tag without a digest":   {"registry.example", uploaded, map[string]string{"3.10": old, "3.10.2": ""}, nil, 0, "does not let the content"},
		"without a digest of its own":     {"registry.example", uploaded, map[string]string{"3.10": "", "3.10.2": fixed}, nil, 0, "does not let the content"},
		"neither has a digest":            {"registry.example", uploaded, map[string]string{"3.10": "", "3.10.2": ""}, nil, 0, "does not let the content"},
		"a mirror is not asked for more":  {"mirror.gcr.io", uploaded, map[string]string{"3.10": old, "3.10.2": fixed}, nil, 0, "mirror"},
		"the list lacks the tag it names": {"registry.example", `{"tags": ["3.10.1", "3.11"]}`, map[string]string{"3.10": old, "3.10.1": fixed}, nil, 0, "lacks the tag"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			registry := &answers{list: test.list, manifests: test.manifests}
			update := facts.Update{Datasource: facts.Container, Package: test.registry + "/acme/web", NewVersion: "3.10"}
			release, err := upstream.New(&http.Client{Transport: registry}, upstream.DockerHub, time.Now).Resolve(t.Context(), update, 0)
			var newer []string
			dated := 0
			for _, tag := range release.Newer {
				newer = append(newer, tag.Version)
				if tag.UploadedAt != nil && tag.UploadedAt.Equal(received) {
					dated++
				}
			}
			if err != nil || !slices.Equal(newer, test.newer) || dated != test.dated || release.TagsListed != (test.unlisted == "") || !strings.Contains(release.TagsUnlisted, test.unlisted) {
				t.Errorf("%+v, %v", release, err)
			}
			if (release.ApartFrom != "") != (len(test.newer) > 0) {
				t.Errorf("apart from %q with %v", release.ApartFrom, newer)
			}
		})
	}
}
