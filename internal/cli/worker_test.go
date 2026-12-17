package cli_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/cli"
	"github.com/sharpintelligence/peephole/internal/sandbox"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == sandbox.EnterCommand {
		os.Exit(cli.Run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, testBuild))
	}
	os.Exit(m.Run())
}

func TestRenderWorker(t *testing.T) {
	t.Parallel()

	if os.Getenv("PEEPHOLE_HELM") == "" || os.Getenv("PEEPHOLE_KUSTOMIZE") == "" {
		if os.Getenv("PEEPHOLE_TEST_REQUIRE_SANDBOX") != "" {
			t.Fatal("PEEPHOLE_HELM and PEEPHOLE_KUSTOMIZE have to be set")
		}
		t.Skip("set PEEPHOLE_HELM and PEEPHOLE_KUSTOMIZE on Linux to run this test")
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var logs lockedBuffer
	code := make(chan int, 1)
	go func() { code <- cli.Run(ctx, []string{"render-worker", "127.0.0.1:0"}, io.Discard, &logs, testBuild) }()
	eventually(t, "the listener", func() bool { return logs.listenAddress() != "" || len(code) > 0 })
	if logs.listenAddress() == "" {
		t.Fatal(logs.String())
	}
	if got := fetch(t, "http://"+logs.listenAddress()+"/healthz"); got != "" {
		t.Errorf("healthz = %q", got)
	}
	stop()
	if got := <-code; got != cli.ExitSuccess || !strings.Contains(logs.String(), "kustomize v") {
		t.Errorf("exit code = %d\n%s", got, logs.String())
	}
	var busy lockedBuffer
	if got := cli.Run(t.Context(), []string{"render-worker", "256.0.0.1:1"}, io.Discard, &busy, testBuild); got != cli.ExitFailure {
		t.Errorf("exit code = %d\n%s", got, busy.String())
	}
}

func TestRenderWorkerNeedsItsTools(t *testing.T) {
	t.Setenv("PEEPHOLE_HELM", filepath.Join(t.TempDir(), "helm"))

	var logs lockedBuffer
	if got := cli.Run(t.Context(), []string{"render-worker"}, io.Discard, &logs, testBuild); got != cli.ExitFailure || !strings.Contains(logs.String(), "peephole: ") {
		t.Errorf("exit code = %d\n%s", got, logs.String())
	}
	if got := cli.Run(t.Context(), []string{"render-worker", "a", "b"}, io.Discard, &logs, testBuild); got != cli.ExitUsage {
		t.Errorf("exit code = %d", got)
	}
}
