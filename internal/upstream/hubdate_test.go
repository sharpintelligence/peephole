package upstream_test

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const hubAPI = "hub.docker.com"

type hubAnswer struct {
	status int
	body   string
}

// imageDatedBy resolves an image whose registry serves the given digest for
// every tag and has no content by its digest, and tells how often Docker Hub was asked about a tag.
func imageDatedBy(t *testing.T, hub hubAnswer, served string, update facts.Update) (facts.Release, int32) {
	t.Helper()
	var asked atomic.Int32
	client := &http.Client{Transport: transport(func(request *http.Request) *http.Response {
		answer := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"tags": []}`))}
		switch {
		case request.URL.Host == hubAPI:
			asked.Add(1)
			answer.StatusCode, answer.Body = hub.status, io.NopCloser(strings.NewReader(hub.body))
		case strings.Contains(request.URL.Path, "/manifests/sha256:"):
			answer.StatusCode = http.StatusNotFound
		case strings.Contains(request.URL.Path, "/manifests/"):
			answer.Header.Set("Docker-Content-Digest", served)
		}
		return answer
	})}
	release, err := upstream.New(client, upstream.DockerHub, func() time.Time { return now }).Resolve(t.Context(), update, 0)
	if err != nil {
		t.Fatalf("%+v, %v", release, err)
	}
	return release, asked.Load()
}

func TestAnImageIsDatedOnlyByDockerHubForTheDigestItNames(t *testing.T) {
	t.Parallel()

	const other = "sha256:other"
	pushed := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	names := func(digest, date string) hubAnswer {
		return hubAnswer{http.StatusOK, `{"digest":"` + digest + `","tag_last_pushed":` + date + `}`}
	}
	const date = `"2026-05-01T00:00:00Z"`
	for name, test := range map[string]struct {
		image  string
		pinned string
		served string
		hub    hubAnswer
		dated  bool
		asked  int32
	}{
		"official image":                        {"cache", digest, digest, names(digest, date), true, 1},
		"a publisher's repository":              {"acme/cache", digest, digest, names(digest, date), true, 1},
		"Docker Hub names another digest":       {"cache", digest, digest, names(other, date), false, 1},
		"Docker Hub names no digest":            {"cache", digest, digest, hubAnswer{http.StatusOK, `{"tag_last_pushed":` + date + `}`}, false, 1},
		"Docker Hub has no date":                {"cache", digest, digest, names(digest, "null"), false, 1},
		"Docker Hub leaves the date out":        {"cache", digest, digest, hubAnswer{http.StatusOK, `{"digest":"` + digest + `"}`}, false, 1},
		"Docker Hub does not have the tag":      {"cache", digest, digest, hubAnswer{http.StatusNotFound, ""}, false, 1},
		"the registry serves other content":     {"cache", digest, other, names(digest, date), false, 0},
		"another registry":                      {"ghcr.io/library/cache", digest, digest, names(digest, date), false, 0},
		"another registry with a date of its":   {"registry.k8s.io/cache", digest, digest, names(digest, date), false, 0},
		"another registry named like the first": {"docker.io.example/library/cache", digest, digest, names(digest, date), false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			update := facts.Update{Datasource: facts.Container, Package: test.image, NewVersion: "8-alpine", NewDigest: test.pinned}
			release, asked := imageDatedBy(t, test.hub, test.served, update)
			if got := release.PublishedAt; (got != nil) != test.dated || test.dated && !got.Equal(pushed) {
				t.Errorf("published at %v, want a date: %t", got, test.dated)
			}
			if asked != test.asked {
				t.Errorf("Docker Hub was asked %d times, want %d", asked, test.asked)
			}
			if release.ClaimedAt != nil || release.ReceivedAt != nil || !release.PinnedAt.IsZero() {
				t.Errorf("the resolver dated the image by more than Docker Hub: %+v", release)
			}
		})
	}
}

func TestARecordedAnswerOfDockerHubDatesItsDigest(t *testing.T) {
	t.Parallel()

	recorded, err := os.ReadFile(filepath.Join("testdata", "hub-tag-of-an-official-image.json"))
	if err != nil {
		t.Fatal(err)
	}
	var tag struct {
		Name   string `json:"name"`
		Digest string `json:"digest"`
	}
	if err := json.Unmarshal(recorded, &tag); err != nil {
		t.Fatal(err)
	}
	pushed := time.Date(2026, 3, 24, 19, 58, 26, 380_078_000, time.UTC)
	for name, test := range map[string]struct {
		pinned string
		dated  bool
	}{
		"the digest that the tag had": {tag.Digest, true},
		"a digest of one platform":    {"sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			update := facts.Update{Datasource: facts.Container, Package: "busybox", NewVersion: tag.Name, NewDigest: test.pinned}
			release, _ := imageDatedBy(t, hubAnswer{http.StatusOK, string(recorded)}, test.pinned, update)
			if got := release.PublishedAt; (got != nil) != test.dated || test.dated && !got.Equal(pushed) {
				t.Errorf("published at %v, want a date: %t", got, test.dated)
			}
		})
	}
}
