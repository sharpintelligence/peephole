package cli_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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
