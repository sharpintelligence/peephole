package upstream_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

var (
	now    = time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	digest = "sha256:" + strings.Repeat("b", 64)
)

type registry struct {
	server *httptest.Server
	host   string
}

func newRegistry(t *testing.T, answers map[string]string) registry {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, found := answers[request.URL.EscapedPath()]
		switch {
		case !found:
			writer.WriteHeader(http.StatusNotFound)
		case strings.HasPrefix(body, "status "):
			writer.WriteHeader(map[string]int{"403": http.StatusForbidden, "500": http.StatusInternalServerError}[strings.TrimPrefix(body, "status ")])
		default:
			writer.Header().Set("Docker-Content-Digest", strings.TrimPrefix(body, "digest "))
			_, _ = io.WriteString(writer, body)
		}
	}))
	t.Cleanup(server.Close)
	return registry{server: server, host: strings.TrimPrefix(server.URL, "https://")}
}

func (r registry) resolver() *upstream.Resolver {
	return upstream.New(r.server.Client(), r.server.URL, func() time.Time { return now })
}

type outcome struct {
	availability facts.Availability
	content      facts.ContentState
	published    bool
	claimed      bool
	withdrawn    string
	superseded   string
	failed       bool
}

func describe(release facts.Release, err error) outcome {
	return outcome{
		availability: release.Availability, content: release.Content, published: release.PublishedAt != nil, claimed: release.ClaimedAt != nil,
		withdrawn: release.Withdrawn, superseded: release.SupersededBy, failed: err != nil,
	}
}

var (
	missing     = outcome{availability: facts.Missing, content: facts.ContentUnverified}
	unsupported = outcome{availability: facts.Unsupported, content: facts.ContentUnverified}
	unreachable = outcome{availability: facts.Unreachable, content: facts.ContentUnverified, failed: true}
)

func TestOnlyImagesAndChartsAreLookedUp(t *testing.T) {
	t.Parallel()

	source := newRegistry(t, nil)
	for _, datasource := range []facts.Datasource{facts.NPM, facts.PyPI, facts.Unrecognised, "maven"} {
		if got := describe(source.resolver().Resolve(t.Context(), facts.Update{Datasource: datasource, Registry: source.server.URL, Package: "x", NewVersion: "1.0.0"}, upstream.PollAnswerAge)); got != unsupported {
			t.Errorf("%s: %+v", datasource, got)
		}
	}
}

func TestContainerRegistry(t *testing.T) {
	t.Parallel()

	source := newRegistry(t, map[string]string{"/v2/acme/web/manifests/1.2.4": "digest " + digest, "/v2/private/web/manifests/1.2.4": "status 403", "/v2/down/web/manifests/1.2.4": "status 500"})
	tests := []struct {
		name  string
		image string
		pin   string
		tag   string
		want  outcome
	}{
		{"matches", "acme/web", digest, "1.2.4", outcome{availability: facts.Available, content: facts.ContentMatches}},
		{"tag moved or digest forged", "acme/web", "sha256:other", "1.2.4", outcome{availability: facts.Available, content: facts.ContentDiffers}},
		{"no digest pinned", "acme/web", "", "1.2.4", outcome{availability: facts.Available, content: facts.ContentUnverified}},
		{"no tag to compare with", "acme/web", digest, "", unsupported},
		{"tag deleted", "acme/web", digest, "1.2.5", missing},
		{"private", "private/web", digest, "1.2.4", unsupported},
		{"down", "down/web", digest, "1.2.4", unreachable},
		{"impossible name", "acme/%zz", digest, "1.2.4", unsupported},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			update := facts.Update{Datasource: facts.Container, Package: source.host + "/" + test.image, NewVersion: test.tag, NewDigest: test.pin}
			if got := describe(source.resolver().Resolve(t.Context(), update, upstream.PollAnswerAge)); got != test.want {
				t.Errorf("got  %+v\nwant %+v", got, test.want)
			}
		})
	}
}

func TestContainerRegistryWithAnonymousTokens(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		tokens http.HandlerFunc
		realm  string
		want   outcome
	}{
		{"token", func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, `{"token":"anonymous"}`)
		}, "/token", outcome{availability: facts.Available, content: facts.ContentMatches}},
		{"access token", func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, `{"access_token":"anonymous"}`)
		}, "/token", outcome{availability: facts.Available, content: facts.ContentMatches}},
		{"useless token", func(writer http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(writer, `{"token":"other"}`) }, "/token", unsupported},
		{"malformed token", func(writer http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(writer, `{`) }, "/token", unreachable},
		{"forbidden", func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusForbidden) }, "/token", unsupported},
		{"login required", func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusUnauthorized) }, "/token", unsupported},
		{"issuer down", func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusBadGateway) }, "/token", unreachable},
		{"no realm", nil, "", unsupported},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path == "/token" {
					if request.URL.Query().Get("scope") != "repository:acme/web:pull" || request.URL.Query().Get("service") != "registry" {
						writer.WriteHeader(http.StatusBadRequest)
						return
					}
					test.tokens(writer, request)
					return
				}
				if request.Header.Get("Authorization") != "Bearer anonymous" {
					if test.realm != "" {
						writer.Header().Set("WWW-Authenticate", `Bearer realm="https://`+request.Host+test.realm+`",service="registry",scope="ignored"`)
					}
					writer.WriteHeader(http.StatusUnauthorized)
					return
				}
				writer.Header().Set("Docker-Content-Digest", digest)
				_, _ = io.WriteString(writer, `{"tags": []}`)
			}))
			t.Cleanup(server.Close)
			source := registry{server: server, host: strings.TrimPrefix(server.URL, "https://")}
			update := facts.Update{Datasource: facts.Container, Package: source.host + "/acme/web", NewVersion: "1.2.4", NewDigest: digest}
			if got := describe(source.resolver().Resolve(t.Context(), update, upstream.PollAnswerAge)); got != test.want {
				t.Errorf("got  %+v\nwant %+v", got, test.want)
			}
		})
	}
}

type dockerHub struct {
	handler http.Handler
}

func (d dockerHub) RoundTrip(request *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	d.handler.ServeHTTP(recorder, request)
	return recorder.Result(), nil
}

func TestDockerHubPushDate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		image  string
		status int
		body   string
		want   outcome
	}{
		{"official image", "cache", http.StatusOK, `{"digest":"` + digest + `","tag_last_pushed":"2026-05-01T00:00:00Z"}`, outcome{availability: facts.Available, content: facts.ContentMatches, published: true}},
		{"with the registry's name", "docker.io/library/cache", http.StatusOK, `{"digest":"` + digest + `","tag_last_pushed":"2026-05-01T00:00:00Z"}`, outcome{availability: facts.Available, content: facts.ContentMatches, published: true}},
		{"registry down although the date is known", "down", http.StatusOK, `{"digest":"` + digest + `","tag_last_pushed":"2026-05-01T00:00:00Z"}`, unreachable},
		{"date of another digest", "cache", http.StatusOK, `{"digest":"sha256:other","tag_last_pushed":"2026-05-01T00:00:00Z"}`, outcome{availability: facts.Available, content: facts.ContentMatches}},
		{"malformed date", "cache", http.StatusOK, "{", unreachable},
		{"no date", "cache", http.StatusNotFound, "", outcome{availability: facts.Available, content: facts.ContentMatches}},
		{"down", "cache", http.StatusInternalServerError, "", unreachable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			client := &http.Client{Transport: dockerHub{http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				switch request.URL.Host + request.URL.Path {
				case "registry-1.docker.io/v2/library/down/manifests/8-alpine":
					writer.WriteHeader(http.StatusInternalServerError)
				case "hub.docker.com/v2/namespaces/library/repositories/down/tags/8-alpine":
					_, _ = io.WriteString(writer, test.body)
				case "registry-1.docker.io/v2/library/cache/manifests/8-alpine":
					writer.Header().Set("Docker-Content-Digest", digest)
				case "hub.docker.com/v2/namespaces/library/repositories/cache/tags/8-alpine":
					writer.WriteHeader(test.status)
					_, _ = io.WriteString(writer, test.body)
				default:
					writer.WriteHeader(http.StatusTeapot)
				}
			})}}
			resolver := upstream.New(client, upstream.DockerHub, func() time.Time { return now })
			update := facts.Update{Datasource: facts.Container, Package: test.image, NewVersion: "8-alpine", NewDigest: digest}
			if got := describe(resolver.Resolve(t.Context(), update, upstream.PollAnswerAge)); got != test.want {
				t.Errorf("got  %+v\nwant %+v", got, test.want)
			}
		})
	}
}

func TestRegistriesThatAnswerBadly(t *testing.T) {
	t.Parallel()

	const tooLarge = 32<<20 + 1
	for name, test := range map[string]struct {
		answer http.HandlerFunc
		want   outcome
		text   string
	}{
		"no digest": {func(http.ResponseWriter, *http.Request) {}, outcome{availability: facts.Available, content: facts.ContentUnverified}, ""},
		"unusable realm": {func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("WWW-Authenticate", `Bearer realm="http://["`)
			writer.WriteHeader(http.StatusUnauthorized)
		}, unsupported, ""},
		"token issuer down": {func(writer http.ResponseWriter, request *http.Request) {
			if request.URL.Path == "/token" {
				writer.WriteHeader(http.StatusBadGateway)
				return
			}
			writer.Header().Set("WWW-Authenticate", `Bearer realm="https://`+request.Host+`/token"`)
			writer.WriteHeader(http.StatusUnauthorized)
		}, unreachable, "the registry answered 502"},
		"token too large": {func(writer http.ResponseWriter, request *http.Request) {
			if request.URL.Path == "/token" {
				_, _ = writer.Write(make([]byte, tooLarge))
				return
			}
			writer.Header().Set("WWW-Authenticate", `Bearer realm="https://`+request.Host+`/token"`)
			writer.WriteHeader(http.StatusUnauthorized)
		}, unsupported, ""},
		"token cut short": {func(writer http.ResponseWriter, request *http.Request) {
			if request.URL.Path == "/token" {
				writer.Header().Set("Content-Length", "100")
				_, _ = io.WriteString(writer, `{"token":"x"}`)
				return
			}
			writer.Header().Set("WWW-Authenticate", `Bearer realm="https://`+request.Host+`/token"`)
			writer.WriteHeader(http.StatusUnauthorized)
		}, unreachable, "unexpected EOF"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewTLSServer(test.answer)
			t.Cleanup(server.Close)
			update := facts.Update{Datasource: facts.Container, Package: strings.TrimPrefix(server.URL, "https://") + "/web", NewVersion: "1", NewDigest: digest}
			release, err := registry{server: server}.resolver().Resolve(t.Context(), update, upstream.PollAnswerAge)
			if got := describe(release, err); got != test.want || test.text != "" && !strings.Contains(err.Error(), test.text) {
				t.Errorf("got %+v, %v", got, err)
			}
		})
	}
}

// TestARefusedImageTagIsNotServed tells a registry that refuses to say what a
// tag serves from every other answer that leaves nothing to decide on.
func TestARefusedImageTagIsNotServed(t *testing.T) {
	t.Parallel()

	const tag, other = "/v2/web/manifests/1", "sha256:other"
	challenge := func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("WWW-Authenticate", `Bearer realm="https://`+request.Host+`/token"`)
		writer.WriteHeader(http.StatusUnauthorized)
	}
	status := func(code int) http.HandlerFunc {
		return func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(code) }
	}
	for name, test := range map[string]struct {
		answers      map[string]http.HandlerFunc
		availability facts.Availability
		want         bool
	}{
		"forbidden":      {map[string]http.HandlerFunc{tag: status(http.StatusForbidden)}, facts.Unsupported, true},
		"login required": {map[string]http.HandlerFunc{tag: status(http.StatusUnauthorized)}, facts.Unsupported, true},
		"token refused":  {map[string]http.HandlerFunc{tag: challenge, "/token": status(http.StatusForbidden)}, facts.Unsupported, true},
		"token that opens nothing": {map[string]http.HandlerFunc{tag: challenge, "/token": func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, `{"token":"x"}`)
		}}, facts.Unsupported, true},
		"not found":         {nil, facts.Missing, false},
		"down":              {map[string]http.HandlerFunc{tag: status(http.StatusInternalServerError)}, facts.Unreachable, false},
		"token issuer down": {map[string]http.HandlerFunc{tag: challenge, "/token": status(http.StatusBadGateway)}, facts.Unreachable, false},
		"token too large": {map[string]http.HandlerFunc{tag: challenge, "/token": func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = writer.Write(make([]byte, 32<<20+1))
		}}, facts.Unsupported, false},
		"served": {map[string]http.HandlerFunc{tag: func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Docker-Content-Digest", digest)
		}}, facts.Available, false},
		"other content served and the pinned one refused": {map[string]http.HandlerFunc{tag: func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Docker-Content-Digest", other)
		}, "/v2/web/manifests/" + digest: status(http.StatusForbidden)}, facts.Unsupported, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if answer, found := test.answers[request.URL.Path]; found {
					answer(writer, request)
					return
				}
				writer.WriteHeader(http.StatusNotFound)
			}))
			t.Cleanup(server.Close)
			update := facts.Update{Datasource: facts.Container, Package: strings.TrimPrefix(server.URL, "https://") + "/web", NewVersion: "1", NewDigest: digest}
			release, _ := registry{server: server}.resolver().Resolve(t.Context(), update, upstream.PollAnswerAge)
			if release.Availability != test.availability || release.NotServed != test.want {
				t.Errorf("availability = %s, not served = %v, want %s and %v", release.Availability, release.NotServed, test.availability, test.want)
			}
			if test.want && release.ServedDigest != "" {
				t.Errorf("served digest = %q for a tag the registry refused", release.ServedDigest)
			}
		})
	}
	source := newRegistry(t, nil)
	update := facts.Update{Datasource: facts.Container, Package: source.host + "/web", NewDigest: digest}
	if release, _ := source.resolver().Resolve(t.Context(), update, upstream.PollAnswerAge); release.Availability != facts.Unsupported || release.NotServed {
		t.Errorf("an image without a tag: %+v, want nothing that was asked", release)
	}
}

func TestRegistryThatIsNotThere(t *testing.T) {
	t.Parallel()

	source := newRegistry(t, nil)
	update := facts.Update{Datasource: facts.Container, Package: "127.0.0.1:1/web", NewVersion: "1", NewDigest: digest}
	if got := describe(source.resolver().Resolve(t.Context(), update, upstream.PollAnswerAge)); got != unreachable {
		t.Errorf("got %+v", got)
	}
}

func TestHelm(t *testing.T) {
	t.Parallel()

	source := newRegistry(t, map[string]string{
		"/charts/index.yaml": "entries:\n  db:\n    - {version: 1.0.0, created: 2026-05-01T00:00:00Z, deprecated: true}\n    - {version: 1.0.1, created: 2026-05-02T00:00:00Z}\n    - {version: 2.0.0}\n    - {version: 1.5.0, created: 2026-05-01T00:00:00Z}\n    - {version: 1.5.1-debug, created: 2026-05-02T00:00:00Z}\n    - {version: 1.7.0, created: 2026-05-01T00:00:00Z}\n    - {version: 1.7.1, created: 2026-05-09T00:00:00Z}\n",
		"/down/index.yaml":   "status 500",
		"/broken/index.yaml": "entries: [",
	})
	base := source.server.URL
	for name, test := range map[string]struct {
		registry, version string
		want              outcome
	}{
		"found, only a claimed date":  {base + "/charts", "1.0.1", outcome{availability: facts.Available, content: facts.ContentUnverified, claimed: true}},
		"replaced by another flavour": {base + "/charts", "1.5.0", outcome{availability: facts.Available, content: facts.ContentUnverified, claimed: true}},
		"replaced much later":         {base + "/charts", "1.7.0", outcome{availability: facts.Available, content: facts.ContentUnverified, claimed: true}},
		"index down":                  {base + "/down", "1.0.0", unreachable},
		"deprecated and replaced":     {base + "/charts", "1.0.0", outcome{availability: facts.Available, content: facts.ContentUnverified, claimed: true, withdrawn: "deprecated", superseded: "1.0.1"}},
		"no date":                     {base + "/charts", "2.0.0", outcome{availability: facts.Available, content: facts.ContentUnverified}},
		"version missing":             {base + "/charts", "3.0.0", missing},
		"index missing":               {base + "/none", "1.0.0", missing},
		"malformed":                   {base + "/broken", "1.0.0", unreachable},
		"repository is not a web URL": {"file:///charts", "1.0.0", unsupported},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			update := facts.Update{Datasource: facts.Helm, Registry: test.registry, Package: "db", NewVersion: test.version}
			if got := describe(source.resolver().Resolve(t.Context(), update, upstream.PollAnswerAge)); got != test.want {
				t.Errorf("got  %+v\nwant %+v", got, test.want)
			}
		})
	}
}

func TestAnswersAreRememberedForAWhile(t *testing.T) {
	t.Parallel()

	const digestOfEmptyObject = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
	var requests atomic.Int32
	current := now
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		current = current.Add(time.Minute)
		writer.Header().Set("Docker-Content-Digest", digest)
		if strings.HasSuffix(request.URL.Path, "/tags/list") {
			_, _ = io.WriteString(writer, `{"tags": ["1.2.4"]}`)
			return
		}
		_, _ = io.WriteString(writer, "{}")
	}))
	t.Cleanup(server.Close)
	resolver := upstream.New(server.Client(), server.URL, func() time.Time { return current })
	ask := func(pinned string, maxAge time.Duration) facts.Release {
		t.Helper()
		release, err := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.Container, Package: strings.TrimPrefix(server.URL, "https://") + "/web", NewVersion: "1.2.4", NewDigest: pinned}, maxAge)
		if err != nil {
			t.Fatal(err)
		}
		return release
	}
	first := ask(digest, upstream.PollAnswerAge)
	if first.Content != facts.ContentMatches || !first.CheckedAt.Equal(now) {
		t.Errorf("content %s, checked at %v; want a match from the time before the request", first.Content, first.CheckedAt)
	}
	current = now.Add(20 * time.Minute)
	if again := ask(digest, upstream.PollAnswerAge); !again.CheckedAt.Equal(now) || requests.Load() != 2 {
		t.Errorf("a remembered answer says %v after %d requests", again.CheckedAt, requests.Load())
	}
	if other := ask(digestOfEmptyObject, upstream.PollAnswerAge); other.Content != facts.ContentDiffers || requests.Load() != 5 {
		t.Errorf("another digest got %s after %d requests", other.Content, requests.Load())
	}
	asked := current
	if fresh := ask(digest, upstream.MergeAnswerAge); !fresh.CheckedAt.Equal(asked) || requests.Load() != 7 {
		t.Errorf("before a merge the answer is from %v after %d requests", fresh.CheckedAt, requests.Load())
	}
	current = current.Add(time.Hour)
	ask(digest, upstream.PollAnswerAge)
	if requests.Load() != 9 {
		t.Errorf("%d requests, want a new one after the answer expired", requests.Load())
	}
}
