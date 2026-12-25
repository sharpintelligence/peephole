package cli_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/cli"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/programtest"
)

func TestScanToken(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	if code := cli.Run(t.Context(), []string{"scan-token"}, &stdout, io.Discard, testBuild); code != cli.ExitSuccess {
		t.Fatalf("exit code %d", code)
	}
	words := strings.Fields(stdout.String())
	if !imagescan.ValidTokenHash(words[len(words)-1]) || !strings.Contains(stdout.String(), "peephole_scan_") {
		t.Errorf("output = %s", stdout.String())
	}
}

func fakeTool(t *testing.T, directory string) string {
	t.Helper()
	path := filepath.Join(directory, "tool")
	programtest.Write(t, path, "#!/bin/sh\necho '{\"version\": \"1.2.3\"}'\n")
	return path
}

func TestScanWorker(t *testing.T) {
	t.Parallel()

	claims := make(chan string, 10)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		claims <- request.URL.Path + " " + request.Header.Get("Authorization")
		writer.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	directory := writeFiles(t, map[string]string{"token": "token-text\n"})
	leftover := filepath.Join(directory, "scan-123")
	if err := os.Mkdir(leftover, 0o700); err != nil {
		t.Fatal(err)
	}
	tool := fakeTool(t, directory)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var logs lockedBuffer
	code := make(chan int, 1)
	go func() {
		code <- cli.Run(ctx, []string{
			"scan-worker", "--server", server.URL, "--token-file", filepath.Join(directory, "token"), "--work-dir", directory, "--syft", tool, "--grype=" + tool,
		}, io.Discard, &logs, testBuild)
	}()
	if got := <-claims; got != "/api/scan/v1/claim Bearer token-text" {
		t.Errorf("request = %s", got)
	}
	stop()
	if got := <-code; got != cli.ExitSuccess {
		t.Errorf("exit code %d\n%s", got, logs.String())
	}
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Errorf("the files of an interrupted scan are left: %v", err)
	}
	if strings.Contains(logs.String(), "token-text") || !strings.Contains(logs.String(), "syft 1.2.3, grype 1.2.3") {
		t.Errorf("log = %s", logs.String())
	}
}

func TestScanWorkerWarnsOfAFailedDatabaseUpdate(t *testing.T) {
	t.Parallel()

	const digits = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	finished := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/claim") {
			_, _ = io.WriteString(writer, `{"id": 1, "claim": "c", "image": "127.0.0.1/app", "old_digest": "sha256:`+digits+`", "new_digest": "sha256:`+digits+`", "platforms": ["linux/amd64"], "database_not_before": "2026-05-01T00:00:00Z"}`)
			return
		}
		writer.WriteHeader(http.StatusUnauthorized)
		close(finished)
	}))
	t.Cleanup(server.Close)
	directory := writeFiles(t, map[string]string{"token": "token-text\n"})
	tool := filepath.Join(directory, "tool")
	programtest.Write(t, tool, `#!/bin/sh
case "$1 $2" in
"db update") echo "no space left on device" >&2; exit 1 ;;
"db status") echo '{"built": "2026-05-02T00:00:00Z", "valid": true}' ;;
*) echo '{"version": "1.2.3"}' ;;
esac
`)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var logs lockedBuffer
	code := make(chan int, 1)
	go func() {
		code <- cli.Run(ctx, []string{
			"scan-worker", "--server", server.URL, "--token-file", filepath.Join(directory, "token"), "--work-dir", directory, "--syft", tool, "--grype", tool,
		}, io.Discard, &logs, testBuild)
	}()
	select {
	case <-finished:
	case got := <-code:
		t.Fatalf("exit code %d\n%s", got, logs.String())
	}
	stop()
	<-code
	if got := logs.String(); !strings.Contains(got, "vulnerability database not updated") || !strings.Contains(got, "no space left on device") || !strings.Contains(got, string(imagescan.PullFailed)) {
		t.Errorf("log = %s", got)
	}
}

func TestScanWorkerDoesNotStart(t *testing.T) {
	t.Parallel()

	directory := writeFiles(t, map[string]string{"token": "x", "file": ""})
	token := filepath.Join(directory, "token")
	for _, test := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"token command with arguments", []string{"scan-token", "x"}, cli.ExitUsage, "takes no arguments"},
		{"no server", []string{"scan-worker"}, cli.ExitUsage, "--server"},
		{"bad server", []string{"scan-worker", "--server", "ftp://x"}, cli.ExitUsage, "--server"},
		{"no token", []string{"scan-worker", "--server", "http://x"}, cli.ExitUsage, "--token-file"},
		{"unknown flag", []string{"scan-worker", "--database", "x"}, cli.ExitUsage, "database"},
		{"extra argument", []string{"scan-worker", "--server", "http://x", "more"}, cli.ExitUsage, "unexpected"},
		{"no limit", []string{"scan-worker", "--server", "http://x", "--token-file", token, "--work-dir", directory, "--max-work-mib", "0"}, cli.ExitUsage, "positive"},
		{"token unreadable", []string{"scan-worker", "--server", "http://x", "--token-file", "/missing", "--work-dir", directory}, cli.ExitFailure, "read scan token"},
		{"directory unusable", []string{"scan-worker", "--server", "http://x", "--token-file", token, "--work-dir", filepath.Join(directory, "file")}, cli.ExitFailure, "not a directory"},
		{"no scanner", []string{"scan-worker", "--server", "http://x", "--token-file", token, "--work-dir", directory, "--syft", "/missing"}, cli.ExitFailure, "missing"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer
			if code := cli.Run(t.Context(), test.args, io.Discard, &stderr, testBuild); code != test.code || !strings.Contains(stderr.String(), test.want) {
				t.Errorf("exit code %d, output %s", code, stderr.String())
			}
		})
	}
}
