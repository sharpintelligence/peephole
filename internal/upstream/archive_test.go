package upstream_test

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/upstream"
)

const chartContent = "chart"

func contentDigest(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func TestChartFromARepository(t *testing.T) {
	t.Parallel()

	index := func(entry string) string { return "entries: {web: [{version: 1.0.0}, " + entry + "]}" }
	for name, test := range map[string]struct {
		index string
		want  string
	}{
		"relative address":   {index("{version: 1.2.3, digest: " + contentDigest(chartContent) + ", urls: [files/web.tgz]}"), ""},
		"digest with prefix": {index("{version: 1.2.3, digest: 'sha256:" + contentDigest(chartContent) + "', urls: [files/web.tgz]}"), ""},
		"no digest":          {index("{version: 1.2.3, urls: [files/web.tgz]}"), ""},
		"other content":      {index("{version: 1.2.3, digest: " + contentDigest("other") + ", urls: [files/web.tgz]}"), "does not match"},
		"no such version":    {index("{version: 1.2.4, urls: [files/web.tgz]}"), "does not have it"},
		"no file":            {index("{version: 1.2.3, urls: [files/none.tgz]}"), "does not have it"},
		"bad address":        {index("{version: 1.2.3, urls: ['%']}"), "malformed chart index"},
		"bad index":          {"a: b: c", "malformed chart index"},
		"no index":           {"status 500", "answered 500"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRegistry(t, map[string]string{"/charts/index.yaml": test.index, "/charts/files/web.tgz": chartContent})
			content, err := r.resolver().Chart(t.Context(), r.server.URL+"/charts/", "web", "1.2.3")
			checkChart(t, content, err, test.want)
		})
	}
	r := newRegistry(t, nil)
	if _, err := r.resolver().Chart(t.Context(), "https://charts.example/%zz", "web", "1.2.3"); err == nil {
		t.Error("a malformed address was accepted")
	}
}

func checkChart(t *testing.T, content []byte, err error, want string) {
	t.Helper()
	if want == "" && (err != nil || string(content) != chartContent) {
		t.Errorf("content %q, %v", content, err)
	}
	if want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Errorf("error = %v, want %q", err, want)
	}
}

func TestChartFromARegistry(t *testing.T) {
	t.Parallel()

	const layerType = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"
	layer := func(mediaType, digest string) string {
		return `{"layers":[{"mediaType":"other","digest":"sha256:0"},{"mediaType":"` + mediaType + `","digest":"` + digest + `"}]}`
	}
	valid := "sha256:" + contentDigest(chartContent)
	for name, test := range map[string]struct {
		manifest string
		realm    string
		want     string
	}{
		"chart":            {layer(layerType, valid), "/token", ""},
		"other content":    {layer(layerType, "sha256:"+contentDigest("other")), "/token", "does not match"},
		"an image":         {layer("other", valid), "/token", "not a chart"},
		"a weaker hash":    {layer(layerType, "md5:0"), "/token", "not a chart"},
		"bad manifest":     {"{", "/token", "malformed manifest"},
		"no anonymous use": {layer(layerType, valid), "/denied", "no anonymous access"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var server *httptest.Server
			server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				switch {
				case request.URL.Path == "/token":
					_, _ = io.WriteString(writer, `{"token":"anonymous"}`)
				case request.URL.Path == "/denied":
					writer.WriteHeader(http.StatusForbidden)
				case request.Header.Get("Authorization") != "Bearer anonymous":
					writer.Header().Set("WWW-Authenticate", `Bearer realm="`+server.URL+test.realm+`",service="registry"`)
					writer.WriteHeader(http.StatusUnauthorized)
				case request.URL.Path == "/v2/charts/web/manifests/1.2.3_build":
					_, _ = io.WriteString(writer, test.manifest)
				case strings.HasPrefix(request.URL.Path, "/v2/charts/web/blobs/sha256:"):
					_, _ = io.WriteString(writer, chartContent)
				default:
					writer.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(server.Close)
			resolver := upstream.New(server.Client(), server.URL, time.Now)
			registry := "oci://" + strings.TrimPrefix(server.URL, "https://") + "/charts"
			content, err := resolver.Chart(t.Context(), registry, "web", "1.2.3+build")
			checkChart(t, content, err, test.want)
			if _, err := resolver.Chart(t.Context(), registry, "web", "9.9.9"); err == nil {
				t.Error("a missing version was found")
			}
		})
	}
}

type redirected func(*http.Request) (*http.Response, error)

func (r redirected) RoundTrip(request *http.Request) (*http.Response, error) { return r(request) }

func TestSourceArchive(t *testing.T) {
	t.Parallel()

	r := newRegistry(t, map[string]string{"/acme/base/tar.gz/abc": chartContent})
	client := &http.Client{Transport: redirected(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "codeload.github.com" {
			t.Errorf("asked %s", request.URL)
		}
		request.URL.Host = r.host
		return r.server.Client().Transport.RoundTrip(request)
	})}
	resolver := upstream.New(client, r.server.URL, time.Now)
	content, err := resolver.SourceArchive(t.Context(), "acme/base", "abc")
	checkChart(t, content, err, "")
	_, err = resolver.SourceArchive(t.Context(), "acme/base", "def")
	checkChart(t, nil, err, "does not have it")
}
