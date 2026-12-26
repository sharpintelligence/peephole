package forgejo_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/forgejo"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
)

const (
	host       = "example.com"
	repository = "Codeberg/pages-server"
	api        = "/api/v1/repos/" + repository
	jsonType   = "application/json;charset=utf-8"
	htmlType   = "text/html; charset=utf-8"
	elsewhere  = "https://elsewhere.example/api/v1/repos/" + repository
	renamed    = "/api/v1/repos/Codeberg/another"
)

// answer is what the server says for one address. A body that ends in .json
// is the name of a file in testdata.
type answer struct {
	status   int
	body     string
	kind     string
	location string
	wait     string
}

type server struct {
	mutex sync.Mutex
	asked []string
}

func (s *server) requests() []string {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return slices.Clone(s.asked)
}

func recorded(t *testing.T, name string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", name)) //nolint:gosec // a file of this test
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// serve answers for the one host the tests name, whatever address is dialled,
// and fails the test for a request that carries credentials.
func serve(t *testing.T, answers map[string]answer) (*forgejo.Client, *server) {
	t.Helper()
	seen := &server{}
	listener := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		seen.mutex.Lock()
		seen.asked = append(seen.asked, request.RequestURI)
		seen.mutex.Unlock()
		if request.Method != http.MethodGet || request.Host != host || request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" || !strings.HasPrefix(request.Header.Get("User-Agent"), "peephole") {
			t.Errorf("request %s %s to %s with %v", request.Method, request.RequestURI, request.Host, request.Header)
		}
		found, known := answers[request.RequestURI]
		if !known {
			found = answer{status: http.StatusNotFound, body: "not-found.json"}
		}
		body := found.body
		if strings.HasSuffix(body, ".json") {
			body = recorded(t, body)
		}
		writer.Header().Set("Content-Type", cmpOr(found.kind, jsonType))
		writer.Header().Set("Set-Cookie", "session=1; Path=/")
		if found.location != "" {
			writer.Header().Set("Location", found.location)
		}
		if found.wait != "" {
			writer.Header().Set("Retry-After", found.wait)
		}
		writer.WriteHeader(cmpOr(found.status, http.StatusOK))
		_, _ = writer.Write([]byte(body))
	}))
	t.Cleanup(listener.Close)
	transport := listener.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, listener.Listener.Addr().String())
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(&url.URL{Scheme: "https", Host: host, Path: "/"}, []*http.Cookie{{Name: "session", Value: "kept", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}})
	return &forgejo.Client{HTTP: &http.Client{Transport: transport, Jar: jar}}, seen
}

func cmpOr[T comparable](value, fallback T) T {
	var zero T
	if value == zero {
		return fallback
	}
	return value
}

// kindOf names what callers tell apart about an error.
func kindOf(err error) string {
	var kinds []string
	for name, kind := range map[string]error{"not found": github.ErrNotFound, "incomplete": github.ErrIncomplete, "redirected": forgejo.ErrRedirected} {
		if errors.Is(err, kind) {
			kinds = append(kinds, name)
		}
	}
	slices.Sort(kinds)
	switch {
	case err == nil:
		return ""
	case len(kinds) == 0:
		return "failed"
	}
	return strings.Join(kinds, ", ")
}

func TestRepository(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		asked  string
		answer answer
		public bool
		kind   string
	}{
		"recorded":                {repository, answer{body: "repository.json"}, true, ""},
		"asked in lower case":     {"codeberg/pages-server", answer{body: "repository.json"}, true, ""},
		"private":                 {repository, answer{body: `{"full_name": "Codeberg/pages-server", "private": true}`}, false, ""},
		"visibility not said":     {repository, answer{body: `{"full_name": "Codeberg/pages-server"}`}, false, ""},
		"another name":            {repository, answer{body: `{"full_name": "Codeberg/another", "private": false}`}, false, "not found"},
		"no name":                 {repository, answer{body: `{"private": false}`}, false, "not found"},
		"absent":                  {repository, answer{status: http.StatusNotFound, body: "not-found.json"}, false, "not found"},
		"moved to another host":   {repository, answer{status: http.StatusMovedPermanently, location: elsewhere}, false, "not found, redirected"},
		"renamed on this host":    {repository, answer{status: http.StatusTemporaryRedirect, location: renamed}, false, "not found, redirected"},
		"redirect with an answer": {repository, answer{status: http.StatusFound, location: renamed, body: "repository.json"}, false, "not found, redirected"},
		"too many requests":       {repository, answer{status: http.StatusTooManyRequests, body: "repository.json"}, false, "failed"},
		"server error":            {repository, answer{status: http.StatusInternalServerError, body: "repository.json"}, false, "failed"},
		"another success":         {repository, answer{status: http.StatusAccepted, body: "repository.json"}, false, "failed"},
		"a page":                  {repository, answer{body: "<html>sign in</html>", kind: htmlType}, false, "failed"},
		"a page called JSON":      {repository, answer{body: "<html>sign in</html>"}, false, "failed"},
		"no content type":         {repository, answer{body: "repository.json", kind: "/"}, false, "failed"},
		"too large":               {repository, answer{body: `{"full_name": "Codeberg/pages-server", "private": false, "description": "` + strings.Repeat("x", 4<<20) + `"}`}, false, "incomplete"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client, seen := serve(t, map[string]answer{"/api/v1/repos/" + test.asked: test.answer, renamed: {body: "repository.json"}})
			found, err := client.Repository(t.Context(), host, test.asked)
			if kindOf(err) != test.kind || found.Public != test.public || test.public && found.FullName != repository {
				t.Errorf("repository = %+v, %v, want public %t and %q", found, err, test.public, test.kind)
			}
			if asked := seen.requests(); len(asked) != 1 {
				t.Errorf("requests = %v, want one", asked)
			}
		})
	}
}

func TestTags(t *testing.T) {
	t.Parallel()

	const object = `"object": {"type": "commit", "sha": "5fe4613813898374834e20842bfb80088835db15"}`
	for name, test := range map[string]struct {
		prefix string
		path   string
		answer answer
		want   []string
		kind   string
	}{
		"a version and its parts": {"v4.6", "/git/refs/tags/v4.6", answer{body: "tags-v4.6.json"}, []string{"v4.6", "v4.6.1", "v4.6.2", "v4.6.3"}, ""},
		"prefix inside a number":  {"v1.21.1", "/git/refs/tags/v1.21.1", answer{body: "tags-inside-a-number.json"}, []string{"v1.21.1-0", "v1.21.10-0", "v1.21.11-0", "v1.21.11-1", "v1.21.11-2"}, ""},
		"one tag in a list":       {"v6.2.1", "/git/refs/tags/v6.2.1", answer{body: "tags-v6.2.1.json"}, []string{"v6.2.1"}, ""},
		"one tag alone":           {"v4.6.3", "/git/refs/tags/v4.6.3", answer{body: ` {"ref": "refs/tags/v4.6.3", ` + object + `}`}, []string{"v4.6.3"}, ""},
		"none":                    {"v9", "/git/refs/tags/v9", answer{status: http.StatusNotFound, body: "not-found.json"}, nil, ""},
		"empty list":              {"v9", "/git/refs/tags/v9", answer{body: "[]"}, nil, ""},
		"slash and percent":       {"release/1%", "/git/refs/tags/release%2F1%25", answer{body: `[{"ref": "refs/tags/release/1%2", ` + object + `}]`}, []string{"release/1%2"}, ""},
		"SHA-256 objects":         {"v1", "/git/refs/tags/v1", answer{body: `[{"ref": "refs/tags/v1", "object": {"type": "tag", "sha": "` + strings.Repeat("ab", 32) + `"}}]`}, []string{"v1"}, ""},
		"tag outside the prefix":  {"v4.6", "/git/refs/tags/v4.6", answer{body: "tags.json"}, nil, "incomplete"},
		"a branch":                {"v4.6", "/git/refs/tags/v4.6", answer{body: `[{"ref": "refs/heads/v4.6", ` + object + `}]`}, nil, "incomplete"},
		"a tree":                  {"v4.6", "/git/refs/tags/v4.6", answer{body: `[{"ref": "refs/tags/v4.6", "object": {"type": "tree", "sha": "5fe4613813898374834e20842bfb80088835db15"}}]`}, nil, "incomplete"},
		"points to nothing":       {"v4.6", "/git/refs/tags/v4.6", answer{body: `[{"ref": "refs/tags/v4.6", "object": {"type": "commit", "sha": ""}}]`}, nil, "incomplete"},
		"short object":            {"v4.6", "/git/refs/tags/v4.6", answer{body: `[{"ref": "refs/tags/v4.6", "object": {"type": "commit", "sha": "5fe4613"}}]`}, nil, "incomplete"},
		"no object":               {"v4.6", "/git/refs/tags/v4.6", answer{body: `[{"ref": "refs/tags/v4.6"}]`}, nil, "incomplete"},
		"too large":               {"v4.6", "/git/refs/tags/v4.6", answer{body: "[" + strings.Repeat(" ", 4<<20) + "]"}, nil, "incomplete"},
		"redirect":                {"v4.6", "/git/refs/tags/v4.6", answer{status: http.StatusMovedPermanently, location: renamed + "/git/refs/tags/v4.6"}, nil, "failed"},
		"redirect elsewhere":      {"v4.6", "/git/refs/tags/v4.6", answer{status: http.StatusPermanentRedirect, location: elsewhere + "/git/refs/tags/v4.6"}, nil, "failed"},
		"too many requests":       {"v4.6", "/git/refs/tags/v4.6", answer{status: http.StatusTooManyRequests, body: "tags-v4.6.json"}, nil, "failed"},
		"server error":            {"v4.6", "/git/refs/tags/v4.6", answer{status: http.StatusBadGateway, body: "[]"}, nil, "failed"},
		"a page":                  {"v4.6", "/git/refs/tags/v4.6", answer{body: "<html>sign in</html>", kind: htmlType}, nil, "failed"},
		"text":                    {"v4.6", "/git/refs/tags/v4.6", answer{body: `"refs/tags/v4.6"`}, nil, "failed"},
		"a message":               {"v4.6", "/git/refs/tags/v4.6", answer{body: "not-found.json"}, nil, "incomplete"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client, seen := serve(t, map[string]answer{api + test.path: test.answer, renamed + "/git/refs/tags/v4.6": {body: "tags-v4.6.json"}})
			tags, err := client.Tags(t.Context(), host, repository, test.prefix)
			if kindOf(err) != test.kind {
				t.Fatalf("tags = %v, %v, want %q", tags, err, test.kind)
			}
			var names []string
			for _, tag := range tags {
				names = append(names, tag.Name)
				if len(tag.Object) < 40 {
					t.Errorf("%s points to %q", tag.Name, tag.Object)
				}
			}
			if !slices.Equal(names, test.want) {
				t.Errorf("tags = %v, want %v", names, test.want)
			}
			if asked := seen.requests(); !slices.Equal(asked, []string{api + test.path}) {
				t.Errorf("requests = %v", asked)
			}
		})
	}
}

// TestEveryTagIsListedWithWhatItPointsTo asks with the empty prefix, as for an
// update from 1.9 to 2.0, and expects the tag object of an annotated tag.
func TestEveryTagIsListedWithWhatItPointsTo(t *testing.T) {
	t.Parallel()

	client, seen := serve(t, map[string]answer{api + "/git/refs/tags/": {body: "tags.json"}})
	tags, err := client.Tags(t.Context(), host, repository, "")
	if err != nil || len(tags) != 36 {
		t.Fatalf("%d tags, %v", len(tags), err)
	}
	for kind, want := range map[string]github.Tag{
		"lightweight": {Name: "v4.6.3", Object: "5fe4613813898374834e20842bfb80088835db15"},
		"annotated":   {Name: "v6.3", Object: "f09b82340464ab2a168a858a0ea4f1de0fefea06"},
	} {
		if !slices.Contains(tags, want) {
			t.Errorf("the %s tag %+v is missing in %v", kind, want, tags)
		}
	}
	if asked := seen.requests(); !slices.Equal(asked, []string{api + "/git/refs/tags/"}) {
		t.Errorf("requests = %v", asked)
	}
}

func TestRelease(t *testing.T) {
	t.Parallel()

	const page = "https://example.com/Codeberg/pages-server/releases/tag/"
	for name, test := range map[string]struct {
		tag    string
		path   string
		answer answer
		want   github.Release
		kind   string
	}{
		"recorded": {"v6.4", "/releases/tags/v6.4", answer{body: "release-v6.4.json"}, github.Release{
			Tag: "v6.4", URL: page + "v6.4",
			Body: "New feature: IP logging\r\n\r\nHere is everything that changed from the last release: https://codeberg.org/Codeberg/pages-server/compare/v6.3...v6.4\r\n",
		}, ""},
		"without notes": {"v3.2.1", "/releases/tags/v3.2.1", answer{body: "release-v3.2.1.json"}, github.Release{Tag: "v3.2.1", URL: page + "v3.2.1"}, ""},
		"its own address is not used": {"v1", "/releases/tags/v1", answer{body: `{"tag_name": "v1", "draft": false, "body": "one", "html_url": "https://elsewhere.example/notes", "url": "https://elsewhere.example/api"}`}, github.Release{
			Tag: "v1", URL: page + "v1", Body: "one",
		}, ""},
		"slash and percent": {"release/1%2", "/releases/tags/release%2F1%252", answer{body: `{"tag_name": "release/1%2", "draft": false, "body": "one"}`}, github.Release{
			Tag: "release/1%2", URL: page + "release%2F1%252", Body: "one",
		}, ""},
		"tag without a release":  {"v0.3.1", "/releases/tags/v0.3.1", answer{status: http.StatusNotFound, body: "not-found.json"}, github.Release{}, "not found"},
		"another tag":            {"v6.4", "/releases/tags/v6.4", answer{body: "release-v3.2.1.json"}, github.Release{}, "not found"},
		"another spelling":       {"V6.4", "/releases/tags/V6.4", answer{body: "release-v6.4.json"}, github.Release{}, "not found"},
		"a draft":                {"v6.4", "/releases/tags/v6.4", answer{body: `{"tag_name": "v6.4", "draft": true, "body": "soon"}`}, github.Release{}, "incomplete"},
		"draft not said":         {"v6.4", "/releases/tags/v6.4", answer{body: `{"tag_name": "v6.4", "body": "soon"}`}, github.Release{}, "incomplete"},
		"a draft of another tag": {"v6.4", "/releases/tags/v6.4", answer{body: `{"tag_name": "V6.4", "draft": true, "body": "soon"}`}, github.Release{}, "not found"},
		"a message":              {"v6.4", "/releases/tags/v6.4", answer{body: "not-found.json"}, github.Release{}, "incomplete"},
		"too large":              {"v6.4", "/releases/tags/v6.4", answer{body: `{"tag_name": "v6.4", "draft": false, "body": "` + strings.Repeat("x", 4<<20) + `"}`}, github.Release{}, "incomplete"},
		"redirect":               {"v6.4", "/releases/tags/v6.4", answer{status: http.StatusMovedPermanently, location: renamed + "/releases/tags/v6.4"}, github.Release{}, "failed"},
		"redirect elsewhere":     {"v6.4", "/releases/tags/v6.4", answer{status: http.StatusSeeOther, location: elsewhere + "/releases/tags/v6.4"}, github.Release{}, "failed"},
		"too many requests":      {"v6.4", "/releases/tags/v6.4", answer{status: http.StatusTooManyRequests, body: "release-v6.4.json"}, github.Release{}, "failed"},
		"server error":           {"v6.4", "/releases/tags/v6.4", answer{status: http.StatusServiceUnavailable}, github.Release{}, "failed"},
		"a page":                 {"v6.4", "/releases/tags/v6.4", answer{body: "<html>sign in</html>", kind: htmlType}, github.Release{}, "failed"},
		"a list":                 {"v6.4", "/releases/tags/v6.4", answer{body: "tags-v4.6.json"}, github.Release{}, "failed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client, seen := serve(t, map[string]answer{api + test.path: test.answer, renamed + "/releases/tags/v6.4": {body: "release-v6.4.json"}})
			found, err := client.Release(t.Context(), host, repository, test.tag)
			if kindOf(err) != test.kind || found.Tag != test.want.Tag || found.URL != test.want.URL || found.Body != test.want.Body {
				t.Errorf("release = %+v, %v, want %+v and %q", found, err, test.want, test.kind)
			}
			if asked := seen.requests(); !slices.Equal(asked, []string{api + test.path}) {
				t.Errorf("requests = %v", asked)
			}
		})
	}
}

func TestNothingIsKeptBetweenRequests(t *testing.T) {
	t.Parallel()

	client, seen := serve(t, map[string]answer{api: {body: "repository.json"}, api + "/releases/tags/v6.4": {body: "release-v6.4.json"}})
	for range 2 {
		if _, err := client.Repository(t.Context(), host, repository); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Release(t.Context(), host, repository, "v6.4"); err != nil {
			t.Fatal(err)
		}
	}
	if asked := seen.requests(); len(asked) != 4 {
		t.Errorf("requests = %v", asked)
	}
}

func TestAHostWithTooManyRequestsIsLeftAlone(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, time.May, 20, 12, 0, 0, 0, time.UTC)
	for name, test := range map[string]struct {
		asks string
		wait time.Duration
	}{
		"seconds":           {"600", 10 * time.Minute},
		"a date":            {start.Add(5 * time.Minute).Format(http.TimeFormat), 5 * time.Minute},
		"more than an hour": {"86400", time.Hour},
		"nothing":           {"", time.Minute},
		"no wait":           {"0", time.Minute},
		"not readable":      {"soon", time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := map[string]answer{api: {status: http.StatusTooManyRequests, body: "repository.json", wait: test.asks}}
			client, seen := serve(t, answers)
			moment := start
			client.Now = func() time.Time { return moment }
			refused := func(err error) {
				t.Helper()
				var limited *forgejo.LimitError
				if !errors.As(err, &limited) || limited.Host != host || !limited.Until.Equal(start.Add(test.wait)) || kindOf(err) != "failed" {
					t.Errorf("error = %v, want a wait until %v", err, start.Add(test.wait))
				}
				var stopsEverything *github.RateLimitError
				if errors.As(err, &stopsEverything) {
					t.Errorf("%v counts as the limit of GitHub", err)
				}
			}
			_, err := client.Repository(t.Context(), host, repository)
			refused(err)
			moment = start.Add(test.wait - time.Second)
			_, err = client.Repository(t.Context(), host, repository)
			refused(err)
			_, err = client.Tags(t.Context(), host, repository, "v4.6")
			refused(err)
			_, err = client.Release(t.Context(), host, repository, "v6.4")
			refused(err)
			if asked := seen.requests(); !slices.Equal(asked, []string{api}) {
				t.Errorf("requests during the wait = %v", asked)
			}
			moment = start.Add(test.wait)
			if tags, err := client.Tags(t.Context(), host, repository, "v9"); err != nil || len(tags) != 0 {
				t.Errorf("after the wait: %v, %v", tags, err)
			}
			if asked := seen.requests(); len(asked) != 2 {
				t.Errorf("requests after the wait = %v", asked)
			}
		})
	}
}

func TestALimitIsThatOfOneHost(t *testing.T) {
	t.Parallel()

	const other = "other.example"
	client := &forgejo.Client{HTTP: &http.Client{Transport: roundTrip(func(request *http.Request) *http.Response {
		recorder := httptest.NewRecorder()
		if request.URL.Host == host {
			recorder.WriteHeader(http.StatusTooManyRequests)
		} else {
			recorder.WriteHeader(http.StatusNotFound)
		}
		return recorder.Result()
	})}}
	var limited *forgejo.LimitError
	if _, err := client.Tags(t.Context(), host, repository, "v"); !errors.As(err, &limited) {
		t.Errorf("error = %v, want a limit", err)
	}
	if _, err := client.Tags(t.Context(), other, repository, "v"); err != nil {
		t.Errorf("another host: %v", err)
	}
}

type roundTrip func(*http.Request) *http.Response

func (r roundTrip) RoundTrip(request *http.Request) (*http.Response, error) {
	return r(request), nil
}

func TestOnlyAHostIsAsked(t *testing.T) {
	t.Parallel()

	client, seen := serve(t, nil)
	for _, named := range []string{"", "example.com/api", "user@example.com", "user:secret@example.com", "example.com?x=", "example.com#x", "exa mple.com"} {
		if _, err := client.Repository(t.Context(), named, repository); err == nil || kindOf(err) != "failed" {
			t.Errorf("%q: %v", named, err)
		}
	}
	if asked := seen.requests(); len(asked) != 0 {
		t.Errorf("requests = %v", asked)
	}
}

func TestTheClientOnlyReachesPublicAddressesOverHTTPS(t *testing.T) {
	t.Parallel()

	local := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a local server was asked") }))
	t.Cleanup(local.Close)
	client := forgejo.NewClient()
	if _, err := client.Repository(t.Context(), local.Listener.Addr().String(), repository); !errors.Is(err, guardedhttp.ErrRefused) {
		t.Errorf("a loopback address: %v", err)
	}
	if _, err := client.Tags(t.Context(), "localhost", repository, "v"); !errors.Is(err, guardedhttp.ErrRefused) {
		t.Errorf("a local name: %v", err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+api, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.HTTP.Do(request)
	if err == nil {
		_ = response.Body.Close()
	}
	if !errors.Is(err, guardedhttp.ErrRefused) {
		t.Errorf("plain HTTP: %v", err)
	}
}
