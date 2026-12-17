package gomodule_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"

	"github.com/sharpintelligence/peephole/internal/gomodule"
)

func TestRetraction(t *testing.T) {
	t.Parallel()

	const retracting = "module example.com/web\n\n// broken release\nretract v1.2.3\n\nretract [v1.0.0, v1.1.0]\n"
	answers := map[string]string{
		"/example.com/web/@v/v1.3.0.mod":          retracting,
		"/example.com/web/@v/v2.0.0-rc.1.mod":     "module example.com/web\n",
		"/example.com/nightly/@latest":            `{"Version": "v0.5.0"}`,
		"/example.com/nightly/@v/v0.5.0.mod":      "module example.com/nightly\n\nretract v0.4.0\n",
		"/example.com/unreadable/@latest":         "nonsense",
		"/example.com/unreadable/@v/v1.0.0.mod":   "module (",
		"/example.com/unreadable/@v/v1.0.0.info":  `{"Version": "v2.0.0"}`,
		"/example.com/nightly/@v/v1.0.0-rc.1.mod": "module example.com/nightly\n\nretract v0.3.0\n",
		"/example.com/nightly/@v/v0.1.0-beta.mod": "module example.com/nightly\n",
		"/example.com/unreadable/@v/v1.1.0.mod":   strings.Repeat(" ", 16<<20+1),
		"/example.com/unreadable/@v/v1.1.0.info":  "nonsense",
		"/example.com/unreadable/@v/list":         "v1.0.0\nnonsense\nv1.1.0\n",
	}
	client := newInternet(t, func(writer http.ResponseWriter, path string) bool {
		answer, found := answers[path]
		if found {
			_, _ = fmt.Fprint(writer, answer)
		}
		return found
	}).client()
	tests := []struct {
		version  string
		versions []string
		want     string
		failure  string
	}{
		{"example.com/web v1.2.3", []string{"v1.2.3", "v1.3.0", "v2.0.0-rc.1"}, "retracted by its author: broken release", ""},
		{"example.com/web v1.0.5", []string{"v1.3.0"}, "retracted by its author:", ""},
		{"example.com/web v1.2.0", []string{"v1.3.0"}, "", ""},
		{"example.com/nightly v0.4.0", nil, "retracted by its author:", ""},
		{"example.com/nightly v0.3.0", []string{"v1.0.0-rc.1", "v0.1.0-beta"}, "retracted by its author:", ""},
		{"example.com/unreadable v1.0.0", nil, "", "malformed answer"},
		{"example.com/unreadable v1.0.0", []string{"v1.0.0"}, "", "read go.mod of"},
		{"example.com/unreadable v1.0.0", []string{"v1.1.0"}, "", "too much data"},
		{"example.com/unreadable v1.0.0", []string{"v3.0.0"}, "", "not a public module version"},
	}
	for _, test := range tests {
		got, err := client.Retraction(t.Context(), parseVersion(test.version), test.versions)
		if got != test.want || (err == nil) != (test.failure == "") || err != nil && !strings.Contains(err.Error(), test.failure) {
			t.Errorf("%s of %v: %q, %v", test.version, test.versions, got, err)
		}
	}
	for version, failure := range map[string]string{"v1.0.0": "described v2.0.0 instead", "v1.1.0": "malformed answer", "v1!": "disallowed"} {
		if _, err := client.ClaimedTime(t.Context(), parseVersion("example.com/unreadable "+version)); err == nil || !strings.Contains(err.Error(), failure) {
			t.Errorf("%s: %v", version, err)
		}
	}
	if versions, err := client.Versions(t.Context(), "example.com/unreadable"); err != nil || len(versions) != 2 {
		t.Errorf("versions = %v, %v", versions, err)
	}
	if _, err := client.Versions(t.Context(), "example.com/not a path"); err == nil {
		t.Error("a path that is none was asked about")
	}
}

// TestDatabaseThatSaysTwoThings has a server that gives a forged answer to
// the first key and the true one to the second.
func TestDatabaseThatSaysTwoThings(t *testing.T) {
	t.Parallel()

	const subject = "example.com/web v1.3.0"
	var keys []string
	var databases []http.Handler
	for _, answer := range []string{strings.ReplaceAll(sums(t, subject), "h1:", "h1:forged"), sums(t, subject)} {
		signer, verifier, err := note.GenerateKey(nil, databaseName)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, verifier)
		databases = append(databases, sumdb.NewServer(sumdb.NewTestServer(signer, func(string, string) ([]byte, error) { return []byte(answer), nil })))
	}
	var lookups atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasPrefix(request.URL.Path, "/lookup/") {
			lookups.Add(1)
		}
		databases[lookups.Load()-1].ServeHTTP(writer, request)
	}))
	t.Cleanup(server.Close)
	client := gomodule.NewClient(gomodule.Options{HTTP: server.Client(), ChecksumDatabase: server.URL, Keys: keys})
	if hashes, err := client.Hashes(t.Context(), parseVersion(subject)); err == nil || !strings.Contains(err.Error(), "two answers") {
		t.Errorf("hashes = %v, error %v", hashes, err)
	}
}

func TestLocate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		files   []string
		module  string
		problem string
	}{
		{"at the top", []string{"go.mod", "go.sum", "main.go", "go.mod", "go.sum"}, "go.mod", ""},
		{"in a directory", []string{"README.md", "src/go.mod", "src/go.sum", "vendor/elsewhere.txt"}, "src/go.mod", ""},
		{"workspace", []string{"go.mod", "go.sum", "go.work"}, "", "workspace"},
		{"several modules", []string{"go.mod", "go.sum", "tools/go.mod"}, "", "several modules"},
		{"vendored", []string{"src/go.mod", "src/go.sum", "src/vendor/modules.txt"}, "", "copies of its modules in src/vendor/"},
		{"vendored at the top", []string{"go.mod", "go.sum", "vendor/example.com/web/web.go"}, "", "copies of its modules in vendor/"},
		{"no module", []string{"go.sum"}, "", "no go.mod"},
		{"no checksums", []string{"go.mod", "other/go.sum"}, "", "no go.sum"},
	}
	for _, test := range tests {
		module, checksums, problem := gomodule.Locate(test.files)
		if module != test.module || (checksums == "") != (module == "") || (problem == "") != (test.problem == "") || !strings.Contains(problem, test.problem) {
			t.Errorf("%s: %q, %q, %q", test.name, module, checksums, problem)
		}
	}
	for path, want := range map[string]bool{"go.mod": true, "src/go.sum": true, "go.work": false, "go.mod/file": false, "cargo.lock": false} {
		if gomodule.Reads(path) != want {
			t.Errorf("Reads(%q) = %v", path, !want)
		}
	}
}
