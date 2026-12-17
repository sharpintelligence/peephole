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
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho '{\"version\": \"1.2.3\"}'\n"), 0o700); err != nil { //nolint:gosec // the test runs this file
		t.Fatal(err)
	}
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
