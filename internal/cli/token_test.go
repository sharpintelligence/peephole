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
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

type result struct {
	code   int
	stdout string
	stderr string
}

func run(t *testing.T, args ...string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli.Run(t.Context(), args, &stdout, &stderr, testBuild)
	return result{code, stdout.String(), stderr.String()}
}

func tokenConfig(t *testing.T, databaseURL string) string {
	t.Helper()
	return reviewConfig(t, databaseURL, "true")
}

func reviewConfig(t *testing.T, databaseURL, enabled string) string {
	t.Helper()
	directory := writeFiles(t, map[string]string{"policy.yaml": policyText, "db": databaseURL})
	path := filepath.Join(directory, "config.yaml")
	text := configText("127.0.0.1:0", "http://127.0.0.1:1", filepath.Join(directory, "db"), "token_file: /token") + "reviews: {enabled: " + enabled + "}\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTokenLifecycle(t *testing.T) {
	t.Parallel()

	_, databaseURL := storetest.OpenWithURL(t)
	path := tokenConfig(t, databaseURL)
	created := run(t, "token", "create", "--config", path, "builder")
	secret := strings.TrimSpace(created.stdout)
	if created.code != cli.ExitSuccess || !strings.HasPrefix(secret, "peephole_runner_") || strings.Contains(created.stderr, secret) {
		t.Fatalf("create = %+v", created)
	}
	if listed := run(t, "token", "list", "--config="+path); listed.code != cli.ExitSuccess || !strings.Contains(listed.stdout, "runner  builder") || !strings.Contains(listed.stdout, "active") || strings.Contains(listed.stdout, secret) {
		t.Errorf("list = %+v", listed)
	}
	if revoked := run(t, "token", "revoke", "--config", path, "1"); revoked.code != cli.ExitSuccess || revoked.stdout != "revoked token 1\n" {
		t.Errorf("revoke = %+v", revoked)
	}
	if listed := run(t, "token", "list", "--config", path); strings.Contains(listed.stdout, "active") {
		t.Errorf("list = %+v", listed)
	}
	for _, args := range [][]string{{"revoke", "--config", path, "1"}, {"revoke", "--config", path, "x"}, {"create", "--config", path, "bad name"}} {
		if failed := run(t, append([]string{"token"}, args...)...); failed.code != cli.ExitFailure {
			t.Errorf("%v = %+v", args, failed)
		}
	}
	if code := cli.Run(t.Context(), []string{"token", "create", "--config", path, "unseen"}, failingWriter{}, io.Discard, testBuild); code != cli.ExitFailure {
		t.Errorf("exit code = %d", code)
	}
	if listed := run(t, "token", "list", "--config", path); strings.Contains(listed.stdout, "active") {
		t.Errorf("a token nobody saw is still active: %s", listed.stdout)
	}
}

func TestTokenUsage(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{{}, {"show"}, {"create"}, {"create", "name"}, {"create", "--config", "x"}, {"list", "--config", "x", "y"}, {"revoke", "--config", "x"}, {"list", "--other"}} {
		if got := run(t, append([]string{"token"}, args...)...); got.code != cli.ExitUsage {
			t.Errorf("%v = %+v", args, got)
		}
	}
	if got := run(t, "token", "list", "--config", "/nonexistent"); got.code != cli.ExitFailure {
		t.Errorf("result = %+v", got)
	}
	if got := run(t, "token", "list", "--config", tokenConfig(t, "postgres://nobody@127.0.0.1:1/none")); got.code != cli.ExitFailure {
		t.Errorf("result = %+v", got)
	}
	if got := run(t, "token", "list", "--config", tokenConfig(t, storetest.DatabaseURL(t))); got.code != cli.ExitFailure {
		t.Errorf("list without a schema = %+v", got)
	}
}

func TestRunReviewer(t *testing.T) {
	t.Parallel()

	directory := writeFiles(t, map[string]string{"token": "peephole_runner_0123456789\n", "short": "x"})
	token, short := filepath.Join(directory, "token"), filepath.Join(directory, "short")
	empty := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(writer, `{"reviews": []}`) }))
	t.Cleanup(empty.Close)
	for name, test := range map[string]struct {
		args []string
		code int
		want string
	}{
		"nothing to do":    {[]string{"--url", empty.URL, "--token-file", token, "--once", "--", "true"}, cli.ExitSuccess, "no update waits"},
		"no command":       {[]string{"--url", empty.URL, "--token-file", token}, cli.ExitUsage, "needs --url"},
		"unknown flag":     {[]string{"--token", "x"}, cli.ExitUsage, "not defined"},
		"no token file":    {[]string{"--url", empty.URL, "--token-file", "/nonexistent", "true"}, cli.ExitFailure, "read runner token"},
		"empty token file": {[]string{"--url", empty.URL, "--token-file", short, "true"}, cli.ExitFailure, "holds no runner token"},
		"bad address":      {[]string{"--url", "peephole", "--token-file", token, "true"}, cli.ExitFailure, "must be an http"},
	} {
		if got := run(t, append([]string{"run-reviewer"}, test.args...)...); got.code != test.code || !strings.Contains(got.stderr, test.want) {
			t.Errorf("%s = %+v", name, got)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if code := cli.Run(ctx, []string{"run-reviewer", "--url", empty.URL, "--token-file", token, "true"}, io.Discard, io.Discard, testBuild); code != cli.ExitSuccess {
		t.Errorf("exit code after a stop = %d", code)
	}
}

func TestRunReviewerRefusesToPassItsToken(t *testing.T) {
	t.Setenv("LEAK", "peephole_runner_0123456789")

	token := filepath.Join(writeFiles(t, map[string]string{"token": "peephole_runner_0123456789"}), "token")
	if got := run(t, "run-reviewer", "--url", "http://127.0.0.1:1", "--token-file", token, "--pass-env", "LEAK", "true"); got.code != cli.ExitFailure || !strings.Contains(got.stderr, "holds the runner token") {
		t.Errorf("result = %+v", got)
	}
}

func TestServeOffersTheRunnerInterface(t *testing.T) {
	t.Parallel()

	for enabled, want := range map[string]int{"true": http.StatusUnauthorized, "false": http.StatusNotFound} {
		t.Run(enabled, func(t *testing.T) {
			t.Parallel()

			path := reviewConfig(t, storetest.DatabaseURL(t), enabled)
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			var logs lockedBuffer
			code := make(chan int, 1)
			go func() { code <- cli.Run(ctx, []string{"serve", "--config", path}, io.Discard, &logs, testBuild) }()
			eventually(t, "the listener", func() bool { return logs.listenAddress() != "" })
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+logs.listenAddress()+"/runner/v1/reviews", nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			_ = response.Body.Close()
			if response.StatusCode != want {
				t.Errorf("status = %d, want %d", response.StatusCode, want)
			}
			stop()
			if got := <-code; got != cli.ExitSuccess {
				t.Errorf("exit code = %d\n%s", got, logs.String())
			}
		})
	}
}
