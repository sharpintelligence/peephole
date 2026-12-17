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
	"time"

	"github.com/sharpintelligence/peephole/internal/cli"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func TestReportPrintsAWeek(t *testing.T) {
	t.Parallel()

	directory := writeFiles(t, map[string]string{"policy.yaml": policyText, "db": storetest.DatabaseURL(t) + "\n"})
	path := filepath.Join(directory, "config.yaml")
	if err := os.WriteFile(path, []byte(configText(":0", "https://api.example", filepath.Join(directory, "db"), "token_file: /token")), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, week := range [][]string{nil, {"--week", "last"}, {"--week", "current"}, {"--week", "2026-W07"}} {
		var stdout, stderr bytes.Buffer
		args := append([]string{"report", "--config", path}, week...)
		if code := cli.Run(t.Context(), args, &stdout, &stderr, testBuild); code != cli.ExitFailure || !strings.Contains(stderr.String(), "does not exist") {
			t.Errorf("%v: exit code %d, %q", week, code, stderr.String())
		}
	}
	database, err := store.Open(t.Context(), strings.TrimSpace(readFile(t, filepath.Join(directory, "db"))))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	database.Close()
	for _, week := range [][]string{nil, {"--week", "current"}, {"--week", "2026-W07"}} {
		var stdout, stderr bytes.Buffer
		args := append([]string{"report", "--config", path}, week...)
		if code := cli.Run(t.Context(), args, &stdout, &stderr, testBuild); code != cli.ExitSuccess {
			t.Fatalf("%v: exit code %d, %q", week, code, stderr.String())
		}
		for _, want := range []string{"# peephole weekly report 20", "Merged, failed or rolled back", "Unavailable", "A quiet week"} {
			if !strings.Contains(stdout.String(), want) {
				t.Errorf("%v: no %q in\n%s", week, want, stdout.String())
			}
		}
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestReportRefuses(t *testing.T) {
	t.Parallel()

	directory := writeFiles(t, map[string]string{
		"policy.yaml": policyText, "bad.yaml": "version: 3",
		"nodb.yaml": configText(":0", "https://api.example", "/missing", "token_file: /token"),
		"down":      "postgres://nobody@127.0.0.1:1/none",
		"down.yaml": configText(":0", "https://api.example", "DIR/down", "token_file: /token"),
	})
	down := readFile(t, filepath.Join(directory, "down.yaml"))
	if err := os.WriteFile(filepath.Join(directory, "down.yaml"), []byte(strings.ReplaceAll(down, "DIR", directory)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		args   []string
		code   int
		output string
	}{
		{"no config", []string{"report"}, cli.ExitUsage, "needs --config"},
		{"unknown flag", []string{"report", "--config", "x", "--nope"}, cli.ExitUsage, "needs --config"},
		{"extra argument", []string{"report", "--config", "x", "y"}, cli.ExitUsage, "needs --config"},
		{"bad config", []string{"report", "--config", filepath.Join(directory, "bad.yaml")}, cli.ExitFailure, "version must be 1"},
		{"bad week", []string{"report", "--config", filepath.Join(directory, "nodb.yaml"), "--week", "soon"}, cli.ExitFailure, "2026-W07"},
		{"no database file", []string{"report", "--config", filepath.Join(directory, "nodb.yaml")}, cli.ExitFailure, "read database URL"},
		{"database down", []string{"report", "--config", filepath.Join(directory, "down.yaml")}, cli.ExitFailure, "connect to database"},
	} {
		var stdout, stderr bytes.Buffer
		if code := cli.Run(t.Context(), test.args, &stdout, &stderr, testBuild); code != test.code || !strings.Contains(stdout.String()+stderr.String(), test.output) {
			t.Errorf("%s: exit code %d, output %q %q", test.name, code, stdout.String(), stderr.String())
		}
	}
}

func TestServeStartsTheReportWhenAsked(t *testing.T) {
	t.Parallel()

	var issueRequests lockedBuffer
	gitHub := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/repos/acme/reports/issues" {
			_, _ = io.WriteString(&issueRequests, request.Method+" ")
		}
		if request.URL.Path == "/repos/acme/shop/pulls" {
			_, _ = io.WriteString(writer, "[]")
			return
		}
		writer.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(writer, `{"message":"Resource not accessible by integration"}`)
	}))
	t.Cleanup(gitHub.Close)
	directory := writeFiles(t, map[string]string{"policy.yaml": policyText, "db": storetest.DatabaseURL(t) + "\n", "token": "secret"})
	text := configText("127.0.0.1:0", gitHub.URL, filepath.Join(directory, "db"), "token_file: "+filepath.Join(directory, "token")) +
		"report:\n  enabled: true\n  hour: 0\n  issue: {repository: acme/reports}\n  webhook: {url: \"https://127.0.0.1:1/hook\"}\n"
	path := filepath.Join(directory, "config.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	seeded, err := store.Open(t.Context(), strings.TrimSpace(readFile(t, filepath.Join(directory, "db"))))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seeded.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := seeded.RecordPoll(t.Context(), "acme/shop", time.Now().Add(-30*24*time.Hour), store.PollOK); err != nil {
		t.Fatal(err)
	}
	seeded.Close()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var logs lockedBuffer
	code := make(chan int, 1)
	go func() { code <- cli.Run(ctx, []string{"serve", "--config", path}, io.Discard, &logs, testBuild) }()
	eventually(t, "the report to be attempted", func() bool { return strings.Contains(logs.String(), "report not published") })
	stop()
	if got := <-code; got != cli.ExitSuccess {
		t.Errorf("exit code = %d\n%s", got, logs.String())
	}
	if !strings.Contains(issueRequests.String(), "POST") || strings.Contains(logs.String(), "secret") {
		t.Errorf("issue requests %q, logs:\n%s", issueRequests.String(), logs.String())
	}
}
