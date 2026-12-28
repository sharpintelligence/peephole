package cli_test

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/cli"
)

const previewHead = "2222222222222222222222222222222222222222"

func writeTokenFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func previewGitHub(t *testing.T, files string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/repos/acme/shop/pulls/47":
			_, _ = io.WriteString(writer, `{"number":47,"title":"Update tool","state":"open","user":{"id":1},
				"head":{"ref":"renovate/tool","sha":"`+strings.Repeat("1", 40)+`","repo":{"full_name":"acme/shop"}},
				"base":{"ref":"main","sha":"base","repo":{"full_name":"acme/shop","default_branch":"main"}}}`)
		case "/repos/acme/shop/compare/base..." + previewHead:
			_, _ = io.WriteString(writer, `{"total_commits":1,"merge_base_commit":{"sha":"fork"},"commits":[{"sha":"`+previewHead+`","parents":[{"sha":"fork"}]}],"files":`+files+`}`)
		case "/repos/acme/shop/git/trees/fork":
			_, _ = io.WriteString(writer, `{"tree":[{"path":"Dockerfile","mode":"100644","type":"blob","sha":"old"}]}`)
		case "/repos/acme/shop/git/blobs/old":
			_, _ = io.WriteString(writer, `{"encoding":"base64","content":"QVJHIFY9MQpBREQgLS1jaGVja3N1bT1zaGEyNTY6ZjFiYTdlMjkxN2VlMTM5NTYxOGRlMjBhOThkYTBhYTdjMGZiMTc4ODkyNzc5NzY1MTA0N2M1MDUwMmEzNzUzOCBodHRwczovL2V4YW1wbGUuY29tL3Rvb2wtJHtWfS50Z3ogL3QK"}`)
		case "/repos/acme/shop/git/blobs/new":
			_, _ = io.WriteString(writer, `{"encoding":"base64","content":"QVJHIFY9MgpBREQgLS1jaGVja3N1bT1zaGEyNTY6ZjFiYTdlMjkxN2VlMTM5NTYxOGRlMjBhOThkYTBhYTdjMGZiMTc4ODkyNzc5NzY1MTA0N2M1MDUwMmEzNzUzOCBodHRwczovL2V4YW1wbGUuY29tL3Rvb2wtJHtWfS50Z3ogL3QK"}`)
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func TestPreviewFix(t *testing.T) {
	t.Parallel()

	token := writeTokenFile(t)
	nothing := previewGitHub(t, `[{"filename":"README.md","sha":"readme","status":"modified"}]`)
	var stdout, stderr bytes.Buffer
	args := []string{"preview-fix", "--repository", "acme/shop", "--number", "47", "--commit", previewHead, "--token-file", token, "--api-url", nothing.URL}
	if code := cli.Run(t.Context(), args, &stdout, &stderr, testBuild); code != cli.ExitSuccess || stdout.String() != "acme/shop#47 leaves no checksum behind at "+previewHead+"\n" {
		t.Fatalf("exit %d: %s%s", code, stdout.String(), stderr.String())
	}

	elsewhere := previewGitHub(t, `[{"filename":"Dockerfile","sha":"new","status":"modified"}]`)
	stdout.Reset()
	args[len(args)-1] = elsewhere.URL
	if code := cli.Run(t.Context(), args, &stdout, &stderr, testBuild); code != cli.ExitFailure || !strings.Contains(stderr.String(), "not a download from a GitHub release") {
		t.Fatalf("a download from elsewhere: exit %d: %s%s", code, stdout.String(), stderr.String())
	}

	hosts := "fixes:\n  hosts:\n    example.com: {repository: acme/tool, tag: \"v{version}\"}\n"
	directory := writeFiles(t, map[string]string{"peephole.yaml": configText(":0", elsewhere.URL, "/db", "token_file: /token") + hosts})
	stderr.Reset()
	if code := cli.Run(t.Context(), append(args, "--config", filepath.Join(directory, "peephole.yaml")), &stdout, &stderr, testBuild); code != cli.ExitFailure || !strings.Contains(stderr.String(), "Dockerfile line 2: the release of the old version cannot be compared: read release") {
		t.Fatalf("a download from a listed host: exit %d: %s%s", code, stdout.String(), stderr.String())
	}

	stderr.Reset()
	if code := cli.Run(t.Context(), []string{"preview-fix", "--repository", "acme/shop", "--number", "48", "--token-file", token, "--api-url", nothing.URL}, &stdout, &stderr, testBuild); code != cli.ExitFailure {
		t.Fatalf("a missing pull request: exit %d: %s", code, stderr.String())
	}
}

func TestPreviewFixNeedsAPullRequest(t *testing.T) {
	t.Parallel()

	token := writeTokenFile(t)
	for name, args := range map[string][]string{
		"no repository":     {"--number", "1", "--token-file", token},
		"no number":         {"--repository", "acme/shop", "--token-file", token},
		"a bad prefix":      {"--repository", "acme/shop", "--number", "1", "--branch-prefix", "renovate", "--token-file", token},
		"an extra argument": {"--repository", "acme/shop", "--number", "1", "--token-file", token, "more"},
		"an unknown flag":   {"--repository", "acme/shop", "--number", "1", "--push"},
	} {
		var stderr bytes.Buffer
		if code := cli.Run(t.Context(), append([]string{"preview-fix"}, args...), io.Discard, &stderr, testBuild); code != cli.ExitUsage {
			t.Errorf("%s: exit %d, %s", name, code, stderr.String())
		}
	}
	var stderr bytes.Buffer
	if code := cli.Run(t.Context(), []string{"preview-fix", "--repository", "acme/shop", "--number", "1", "--token-file", token, "--api-url", "ftp://x"}, io.Discard, &stderr, testBuild); code != cli.ExitFailure {
		t.Errorf("an invalid address: exit %d, %s", code, stderr.String())
	}
}

func previewWorkflow(t *testing.T) *httptest.Server {
	t.Helper()
	const sum = "f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538"
	blobs := map[string]string{"old": "env:\n  GRYPE_VERSION: 0.122.1\n  GRYPE_SHA256: " + sum + "\n", "new": "env:\n  GRYPE_VERSION: 0.124.0\n  GRYPE_SHA256: " + sum + "\n"}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/repos/acme/shop/pulls/47":
			_, _ = io.WriteString(writer, `{"number":47,"title":"Update grype","state":"open","user":{"id":1},
				"head":{"ref":"renovate/grype","sha":"`+previewHead+`","repo":{"full_name":"acme/shop"}},
				"base":{"ref":"main","sha":"base","repo":{"full_name":"acme/shop","default_branch":"main"}}}`)
		case "/repos/acme/shop/compare/base..." + previewHead:
			_, _ = io.WriteString(writer, `{"total_commits":1,"merge_base_commit":{"sha":"fork"},"commits":[{"sha":"`+previewHead+`","parents":[{"sha":"fork"}]}],"files":[{"filename":".github/workflows/scan.yml","sha":"new","status":"modified","patch":"@@ -2 +2 @@\n-  GRYPE_VERSION: 0.122.1\n+  GRYPE_VERSION: 0.124.0"}]}`)
		case "/repos/acme/shop/git/trees/fork":
			_, _ = io.WriteString(writer, `{"tree":[{"path":".github/workflows/scan.yml","mode":"100644","type":"blob","sha":"old"}]}`)
		case "/repos/acme/shop/git/blobs/old", "/repos/acme/shop/git/blobs/new":
			_, _ = io.WriteString(writer, `{"encoding":"base64","content":"`+base64.StdEncoding.EncodeToString([]byte(blobs[path.Base(request.URL.Path)]))+`"}`)
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func TestPreviewFixReadsTheRulesOfAConfiguration(t *testing.T) {
	t.Parallel()

	token := writeTokenFile(t)
	server := previewWorkflow(t)
	rule := "fixes:\n  repositories: [acme/shop]\n  pins:\n    acme/shop:\n      - file: .github/workflows/scan.yml\n        version: env.GRYPE_VERSION\n        checksums:\n          env.GRYPE_SHA256: https://github.com/anchore/grype/releases/download/v{version}/grype_{version}_linux_amd64.tar.gz\n"
	directory := writeFiles(t, map[string]string{"peephole.yaml": configText(":0", server.URL, "/db", "token_file: /token") + rule, "bad.yaml": "version: 3"})
	args := []string{"preview-fix", "--repository", "acme/shop", "--number", "47", "--token-file", token, "--api-url", server.URL}

	var stdout, stderr bytes.Buffer
	if code := cli.Run(t.Context(), args, &stdout, &stderr, testBuild); code != cli.ExitSuccess || !strings.Contains(stdout.String(), "changes a file in a way that gets no fix") {
		t.Fatalf("without the rule: exit %d: %s%s", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	if code := cli.Run(t.Context(), append(args, "--config", filepath.Join(directory, "peephole.yaml")), &stdout, &stderr, testBuild); code != cli.ExitFailure || !strings.Contains(stderr.String(), "scan.yml line 3: the release of the old version cannot be compared: read release") {
		t.Fatalf("with the rule, the release is looked up: exit %d: %s%s", code, stdout.String(), stderr.String())
	}
	keys := "  keys:\n    anchore/grype: {file: " + filepath.Join(directory, "missing.asc") + ", fingerprints: [0123456789ABCDEF0123456789ABCDEF01234567]}\n"
	if err := os.WriteFile(filepath.Join(directory, "keys.yaml"), []byte(configText(":0", server.URL, "/db", "token_file: /token")+rule+keys), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := cli.Run(t.Context(), append(args, "--config", filepath.Join(directory, "keys.yaml")), &stdout, &stderr, testBuild); code != cli.ExitFailure || !strings.Contains(stderr.String(), "fixes.keys: anchore/grype: ") || !strings.Contains(stderr.String(), "missing.asc") {
		t.Fatalf("with keys in a file that is not there: exit %d: %s%s", code, stdout.String(), stderr.String())
	}
	for _, name := range []string{"bad.yaml", "missing.yaml"} {
		stderr.Reset()
		if code := cli.Run(t.Context(), append(args, "--config", filepath.Join(directory, name)), &stdout, &stderr, testBuild); code != cli.ExitFailure {
			t.Errorf("%s: exit %d: %s", name, code, stderr.String())
		}
	}
}
