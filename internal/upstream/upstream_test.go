package upstream_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	repository = "acme/shop"
	goHash     = "h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	goModHash  = "h1:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
)

var (
	now       = time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	published = time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	digest    = "sha256:" + strings.Repeat("b", 64)
)

type fakeGitHub struct {
	commit     string
	commitErr  error
	release    github.Release
	releaseErr error
	releases   []github.Release
	listErr    error
}

func (f fakeGitHub) Release(context.Context, string, string, string) (github.Release, error) {
	return f.release, f.releaseErr
}

func (f fakeGitHub) Releases(context.Context, string, string) ([]github.Release, error) {
	return f.releases, f.listErr
}

func (f fakeGitHub) TagCommit(context.Context, string, string, string) (string, error) {
	return f.commit, f.commitErr
}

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
	base := r.server.URL
	return upstream.New(r.server.Client(), fakeGitHub{}, upstream.Endpoints{NPM: base, PyPI: base, Crates: base, GoProxy: base + "/proxy", GoSum: base + "/sum", DockerHub: base}, func() time.Time { return now })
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

func hashes(values ...string) []facts.Hash {
	var list []facts.Hash
	for _, value := range values {
		list = append(list, facts.Hash{Value: value})
	}
	return list
}

var (
	missing     = outcome{availability: facts.Missing, content: facts.ContentUnverified}
	unsupported = outcome{availability: facts.Unsupported, content: facts.ContentUnverified}
	unreachable = outcome{availability: facts.Unreachable, content: facts.ContentUnverified, failed: true}
)

const (
	npmDocument = `{"time":{"1.2.4":"2026-05-01T00:00:00Z","1.2.5":"2026-05-02T00:00:00Z","1.2.6-rc.1":"2026-05-02T00:00:00Z","1.3.0":"2026-05-02T00:00:00Z"},
		"versions":{"1.2.4":{"deprecated":false,"dist":{"integrity":"sha512-good","shasum":"00ff"}},"1.2.5":{"deprecated":"broken build","dist":{}},"1.2.6-rc.1":{},"1.3.0":{"dist":{"integrity":"sha512-x"}},"1.4.0":{}}}`
	pypiDocument = `{"releases":{"1.0.0":[{"upload_time_iso_8601":"2026-05-01T00:00:00Z","digests":{"sha256":"aa"}},{"upload_time_iso_8601":"2026-05-03T00:00:00Z","digests":{"sha256":"bb"}}],
		"1.0.1":[{"upload_time_iso_8601":"2026-05-20T00:00:00Z","yanked":true,"digests":{"sha256":"cc"}}],"1.0.2":[]}}`
	cratesDocument = `{"versions":[{"num":"1.0.0","created_at":"2026-05-01T00:00:00Z","checksum":"aa"},{"num":"1.0.1","created_at":"2026-05-01T12:00:00Z","checksum":"bb","yanked":true}]}`
)

func TestPackageRegistries(t *testing.T) {
	t.Parallel()

	source := newRegistry(t, map[string]string{
		"/@acme%2Fui": npmDocument, "/pypi/tool/json": pypiDocument, "/api/v1/crates/cache": cratesDocument,
		"/broken": "{", "/down": "status 500", "/pypi/down/json": "status 500", "/api/v1/crates/down": "status 500",
	})
	tests := []struct {
		name   string
		update facts.Update
		want   outcome
	}{
		{"npm matches and was replaced within days", facts.Update{Datasource: facts.NPM, Package: "@acme/ui", NewVersion: "1.2.4", Hashes: hashes("sha512-good")}, outcome{availability: facts.Available, content: facts.ContentMatches, published: true, superseded: "1.2.5"}},
		{"npm old checksum", facts.Update{Datasource: facts.NPM, Package: "@acme/ui", NewVersion: "1.2.4", Hashes: hashes("sha1-AP8=")}, outcome{availability: facts.Available, content: facts.ContentMatches, published: true, superseded: "1.2.5"}},
		{"npm forged hash", facts.Update{Datasource: facts.NPM, Package: "@acme/ui", NewVersion: "1.3.0", Hashes: hashes("sha512-good")}, outcome{availability: facts.Available, content: facts.ContentDiffers, published: true}},
		{"npm deprecated", facts.Update{Datasource: facts.NPM, Package: "@acme/ui", NewVersion: "1.2.5", Hashes: hashes("sha512-good")}, outcome{availability: facts.Available, content: facts.ContentUnverified, published: true, withdrawn: "deprecated: broken build"}},
		{"npm without a hash or date", facts.Update{Datasource: facts.NPM, Package: "@acme/ui", NewVersion: "1.4.0"}, outcome{availability: facts.Available, content: facts.ContentUnverified}},
		{"npm version deleted", facts.Update{Datasource: facts.NPM, Package: "@acme/ui", NewVersion: "9.9.9"}, missing},
		{"npm package deleted", facts.Update{Datasource: facts.NPM, Package: "gone", NewVersion: "1.0.0"}, missing},
		{"npm malformed", facts.Update{Datasource: facts.NPM, Package: "broken", NewVersion: "1.0.0"}, unreachable},
		{"npm down", facts.Update{Datasource: facts.NPM, Package: "down", NewVersion: "1.0.0"}, unreachable},
		{"PyPI matches one of two files", facts.Update{Datasource: facts.PyPI, Package: "tool", NewVersion: "1.0.0", Hashes: hashes("bb")}, outcome{availability: facts.Available, content: facts.ContentMatches, published: true}},
		{"PyPI extra forged hash", facts.Update{Datasource: facts.PyPI, Package: "tool", NewVersion: "1.0.0", Hashes: hashes("aa", "zz")}, outcome{availability: facts.Available, content: facts.ContentDiffers, published: true}},
		{"PyPI yanked", facts.Update{Datasource: facts.PyPI, Package: "tool", NewVersion: "1.0.1", Hashes: hashes("cc")}, outcome{availability: facts.Available, content: facts.ContentMatches, published: true, withdrawn: "yanked"}},
		{"PyPI files deleted", facts.Update{Datasource: facts.PyPI, Package: "tool", NewVersion: "1.0.2"}, missing},
		{"PyPI down", facts.Update{Datasource: facts.PyPI, Package: "down", NewVersion: "1.0.2"}, unreachable},
		{"crate matches and was replaced", facts.Update{Datasource: facts.Crates, Package: "cache", NewVersion: "1.0.0", Hashes: hashes("aa")}, outcome{availability: facts.Available, content: facts.ContentMatches, published: true, superseded: "1.0.1"}},
		{"crate yanked", facts.Update{Datasource: facts.Crates, Package: "cache", NewVersion: "1.0.1", Hashes: hashes("aa")}, outcome{availability: facts.Available, content: facts.ContentDiffers, published: true, withdrawn: "yanked"}},
		{"crate version missing", facts.Update{Datasource: facts.Crates, Package: "cache", NewVersion: "3.0.0"}, missing},
		{"crates down", facts.Update{Datasource: facts.Crates, Package: "down", NewVersion: "3.0.0"}, unreachable},
		{"unknown datasource", facts.Update{Datasource: facts.Unrecognised, Package: "mise.toml: x", NewVersion: "1.0.0"}, unsupported},
		{"datasource from a newer build", facts.Update{Datasource: "maven", Package: "x", NewVersion: "1.0.0"}, unsupported},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := describe(source.resolver().Resolve(t.Context(), repository, test.update, upstream.PollAnswerAge)); got != test.want {
				t.Errorf("got  %+v\nwant %+v", got, test.want)
			}
		})
	}
}

func TestPyPIPublishDateIsTheNewestFile(t *testing.T) {
	t.Parallel()

	source := newRegistry(t, map[string]string{"/pypi/tool/json": pypiDocument})
	release, err := source.resolver().Resolve(t.Context(), repository, facts.Update{Datasource: facts.PyPI, Package: "tool", NewVersion: "1.0.0"}, upstream.PollAnswerAge)
	if err != nil || release.PublishedAt == nil || release.PublishedAt.Day() != 3 {
		t.Errorf("published at %v, %v; want the upload of the last file", release.PublishedAt, err)
	}
}

func goRegistry(change map[string]string) map[string]string {
	answers := map[string]string{
		"/proxy/example.com/!tool/@v/v1.2.0.info": `{"Version":"v1.2.0","Time":"2026-05-01T00:00:00Z"}`,
		"/proxy/example.com/!tool/@v/v1.2.3.info": `{"Version":"v1.2.3","Time":"2026-05-10T00:00:00Z"}`,
		"/proxy/example.com/!tool/@v/v1.2.4.info": `{"Version":"v1.2.4","Time":"2026-05-11T00:00:00Z"}`,
		"/proxy/example.com/!tool/@v/list":        "v1.2.0\nv1.2.3\nv1.2.4\nv1.2.5-rc.1\n",
		"/proxy/example.com/!tool/@latest":        `{"Version":"v1.2.4"}`,
		"/proxy/example.com/!tool/@v/v1.2.4.mod":  "module example.com/Tool\n\nretract v1.0.0 // old\nretract (\n\t[v1.1.0, v1.2.1] // broken\n\t// note\n)\n",
		"/sum/lookup/example.com/!tool@v1.2.0":    "9\nexample.com/Tool v1.2.0 " + goHash + "\nexample.com/Tool v1.2.0/go.mod " + goModHash + "\n\ngo.sum database tree\n",
		"/sum/lookup/example.com/!tool@v1.2.3":    "9\nexample.com/Tool v1.2.3 " + goHash + "\nexample.com/Tool v1.2.3/go.mod " + goModHash + "\n",
	}
	for path, body := range change {
		if body == "" {
			delete(answers, path)
		} else {
			answers[path] = body
		}
	}
	return answers
}

func TestGoModules(t *testing.T) {
	t.Parallel()

	good := []facts.Hash{{Label: "module", Value: goHash}, {Label: "go.mod", Value: goModHash}}
	available := outcome{availability: facts.Available, content: facts.ContentMatches, claimed: true, superseded: "v1.2.4"}
	with := func(change func(*outcome)) outcome { result := available; change(&result); return result }
	const proxy = "/proxy/example.com/!tool/"
	tests := []struct {
		name    string
		version string
		hashes  []facts.Hash
		change  map[string]string
		want    outcome
	}{
		{"matches, replaced a day later, date only claimed", "v1.2.3", good, nil, available},
		{"replaced much later and retracted", "v1.2.0", good, nil, with(func(o *outcome) { o.superseded, o.withdrawn = "", "retracted by its author" })},
		{"newest", "v1.2.3", good, map[string]string{proxy + "@v/list": "v1.2.3\n"}, with(func(o *outcome) { o.superseded = "" })},
		{"retracted alone", "v1.2.3", good, map[string]string{proxy + "@v/v1.2.4.mod": "retract v1.2.3\n"}, with(func(o *outcome) { o.withdrawn = "retracted by its author" })},
		{"no latest version", "v1.2.3", good, map[string]string{proxy + "@latest": ""}, available},
		{"forged hash", "v1.2.3", []facts.Hash{{Label: "module", Value: goModHash}}, nil, with(func(o *outcome) { o.content = facts.ContentDiffers })},
		{"no hash", "v1.2.3", nil, nil, with(func(o *outcome) { o.content = facts.ContentUnverified })},
		{"unknown hash", "v1.2.3", []facts.Hash{{Label: "other", Value: goHash}}, nil, with(func(o *outcome) { o.content = facts.ContentUnverified })},
		{"version missing", "v9.0.0", good, nil, missing},
		{"not in the checksum database", "v1.2.3", good, map[string]string{"/sum/lookup/example.com/!tool@v1.2.3": ""}, missing},
		{"latest down", "v1.2.3", good, map[string]string{proxy + "@latest": "status 500"}, unreachable},
		{"latest definition down", "v1.2.3", good, map[string]string{proxy + "@v/v1.2.4.mod": "status 500"}, unreachable},
		{"list down", "v1.2.3", good, map[string]string{proxy + "@v/list": "status 500"}, unreachable},
		{"replacement down", "v1.2.3", good, map[string]string{proxy + "@v/v1.2.4.info": "status 500"}, unreachable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			source := newRegistry(t, goRegistry(test.change))
			update := facts.Update{Datasource: facts.Go, Package: "example.com/Tool", NewVersion: test.version, Hashes: test.hashes}
			if got := describe(source.resolver().Resolve(t.Context(), repository, update, upstream.PollAnswerAge)); got != test.want {
				t.Errorf("got  %+v\nwant %+v", got, test.want)
			}
		})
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
			if got := describe(source.resolver().Resolve(t.Context(), repository, update, upstream.PollAnswerAge)); got != test.want {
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
			}))
			t.Cleanup(server.Close)
			source := registry{server: server, host: strings.TrimPrefix(server.URL, "https://")}
			update := facts.Update{Datasource: facts.Container, Package: source.host + "/acme/web", NewVersion: "1.2.4", NewDigest: digest}
			if got := describe(source.resolver().Resolve(t.Context(), repository, update, upstream.PollAnswerAge)); got != test.want {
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
		{"date of another digest", "cache", http.StatusOK, `{"digest":"sha256:other","tag_last_pushed":"2026-05-01T00:00:00Z"}`, outcome{availability: facts.Available, content: facts.ContentMatches}},
		{"no date", "cache", http.StatusNotFound, "", outcome{availability: facts.Available, content: facts.ContentMatches}},
		{"down", "cache", http.StatusInternalServerError, "", unreachable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			client := &http.Client{Transport: dockerHub{http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				switch request.URL.Host + request.URL.Path {
				case "registry-1.docker.io/v2/library/cache/manifests/8-alpine":
					writer.Header().Set("Docker-Content-Digest", digest)
				case "hub.docker.com/v2/namespaces/library/repositories/cache/tags/8-alpine":
					writer.WriteHeader(test.status)
					_, _ = io.WriteString(writer, test.body)
				default:
					writer.WriteHeader(http.StatusTeapot)
				}
			})}}
			resolver := upstream.New(client, fakeGitHub{}, upstream.PublicEndpoints(), func() time.Time { return now })
			update := facts.Update{Datasource: facts.Container, Package: test.image, NewVersion: "8-alpine", NewDigest: digest}
			if got := describe(resolver.Resolve(t.Context(), repository, update, upstream.PollAnswerAge)); got != test.want {
				t.Errorf("got  %+v\nwant %+v", got, test.want)
			}
		})
	}
}

func TestHelm(t *testing.T) {
	t.Parallel()

	source := newRegistry(t, map[string]string{
		"/charts/index.yaml": "entries:\n  db:\n    - {version: 1.0.0, created: 2026-05-01T00:00:00Z, deprecated: true}\n    - {version: 1.0.1, created: 2026-05-02T00:00:00Z}\n    - {version: 2.0.0}\n",
		"/broken/index.yaml": "entries: [",
	})
	base := source.server.URL
	for name, test := range map[string]struct {
		registry, version string
		want              outcome
	}{
		"found, only a claimed date":  {base + "/charts", "1.0.1", outcome{availability: facts.Available, content: facts.ContentUnverified, claimed: true}},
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
			if got := describe(source.resolver().Resolve(t.Context(), repository, update, upstream.PollAnswerAge)); got != test.want {
				t.Errorf("got  %+v\nwant %+v", got, test.want)
			}
		})
	}
}

func TestGitHubTags(t *testing.T) {
	t.Parallel()

	soon := published.Add(time.Hour)
	release := github.Release{Tag: "v1.0.0", PublishedAt: &published, Immutable: true}
	down := errors.New("down")
	tests := []struct {
		name    string
		gitHub  fakeGitHub
		version string
		pin     string
		want    outcome
	}{
		{"matches and was replaced", fakeGitHub{commit: "c1", release: release, releases: []github.Release{release, {Tag: "v1.0.1", PublishedAt: &soon}, {Tag: "v1.0.2", Draft: true, PublishedAt: &soon}}}, "v1.0.0", "c1", outcome{availability: facts.Available, content: facts.ContentMatches, published: true, superseded: "v1.0.1"}},
		{"release that can be changed later", fakeGitHub{commit: "c1", release: github.Release{Tag: "v1.0.0", PublishedAt: &published}}, "v1.0.0", "c1", outcome{availability: facts.Available, content: facts.ContentMatches, claimed: true}},
		{"tag moved or commit forged", fakeGitHub{commit: "c2", release: release}, "v1.0.0", "c1", outcome{availability: facts.Available, content: facts.ContentDiffers, published: true}},
		{"tag without a release", fakeGitHub{commit: "c1", releaseErr: github.ErrNotFound}, "v1.0.0", "c1", outcome{availability: facts.Available, content: facts.ContentMatches}},
		{"release without a date", fakeGitHub{commit: "c1", release: github.Release{Prerelease: true}}, "v1.0.0", "c1", outcome{availability: facts.Available, content: facts.ContentMatches, withdrawn: "marked as a pre-release"}},
		{"pinned by tag only", fakeGitHub{commit: "c1", release: release}, "v1.0.0", "", outcome{availability: facts.Available, content: facts.ContentUnverified, published: true}},
		{"tag deleted", fakeGitHub{commitErr: github.ErrNotFound}, "v1.0.0", "c1", missing},
		{"no version", fakeGitHub{}, "", "c1", unsupported},
		{"release down", fakeGitHub{commit: "c1", releaseErr: down}, "v1.0.0", "c1", unreachable},
		{"list down", fakeGitHub{commit: "c1", release: release, listErr: down}, "v1.0.0", "c1", unreachable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			resolver := upstream.New(http.DefaultClient, test.gitHub, upstream.PublicEndpoints(), func() time.Time { return now })
			update := facts.Update{Datasource: facts.GitHub, Package: "up/tool", NewVersion: test.version, NewDigest: test.pin}
			if got := describe(resolver.Resolve(t.Context(), repository, update, upstream.PollAnswerAge)); got != test.want {
				t.Errorf("got  %+v\nwant %+v", got, test.want)
			}
		})
	}
	resolver := upstream.New(http.DefaultClient, fakeGitHub{}, upstream.PublicEndpoints(), func() time.Time { return now })
	if got := describe(resolver.Resolve(t.Context(), repository, facts.Update{Datasource: facts.GitHub, Package: "../../user", NewVersion: "v1"}, upstream.PollAnswerAge)); got != unsupported {
		t.Errorf("a name that is no repository: %+v", got)
	}
}

func TestAnswersAreRememberedForAWhile(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(writer, npmDocument)
	}))
	t.Cleanup(server.Close)
	current := now
	resolver := upstream.New(server.Client(), fakeGitHub{}, upstream.Endpoints{NPM: server.URL}, func() time.Time { return current })
	ask := func(hash string) facts.ContentState {
		release, err := resolver.Resolve(t.Context(), repository, facts.Update{Datasource: facts.NPM, Package: "ui", NewVersion: "1.2.4", Hashes: hashes(hash)}, upstream.PollAnswerAge)
		if err != nil {
			t.Fatal(err)
		}
		return release.Content
	}
	for range 2 {
		if got := ask("sha512-good"); got != facts.ContentMatches || requests.Load() != 1 {
			t.Errorf("content %s after %d requests, want a match after one", got, requests.Load())
		}
	}
	if ask("sha512-forged") != facts.ContentDiffers {
		t.Error("another hash got the remembered answer")
	}
	current = now.Add(20 * time.Minute)
	release, err := resolver.Resolve(t.Context(), repository, facts.Update{Datasource: facts.NPM, Package: "ui", NewVersion: "1.2.4", Hashes: hashes("sha512-good")}, upstream.PollAnswerAge)
	if err != nil || !release.CheckedAt.Equal(now) || requests.Load() != 2 {
		t.Errorf("a remembered answer says it was checked at %v after %d requests, %v", release.CheckedAt, requests.Load(), err)
	}
	release, err = resolver.Resolve(t.Context(), repository, facts.Update{Datasource: facts.NPM, Package: "ui", NewVersion: "1.2.4", Hashes: hashes("sha512-good")}, upstream.MergeAnswerAge)
	if err != nil || !release.CheckedAt.Equal(current) || requests.Load() != 3 {
		t.Errorf("before a merge the answer is from %v after %d requests, %v", release.CheckedAt, requests.Load(), err)
	}
	current = current.Add(time.Hour)
	ask("sha512-good")
	if requests.Load() != 4 {
		t.Errorf("%d requests, want a new one after the answer expired", requests.Load())
	}
}
