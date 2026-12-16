package cli_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/buildinfo"
	"github.com/sharpintelligence/peephole/internal/cli"
)

var testBuild = buildinfo.Info{
	Version:    "v1.2.3",
	Commit:     "0123abc",
	CommitTime: "2026-01-02T03:04:05Z",
	GoVersion:  "go1.27",
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestRun(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{
			name:       "version",
			args:       []string{"version"},
			wantCode:   cli.ExitSuccess,
			wantStdout: "peephole v1.2.3 (commit 0123abc, 2026-01-02T03:04:05Z, go1.27)\n",
		},
		{
			name:       "version with an argument",
			args:       []string{"version", "--json", "extra"},
			wantCode:   cli.ExitUsage,
			wantStderr: "peephole: version takes no arguments, got \"--json\" \"extra\"\nrun 'peephole help' for usage\n",
		},
		{
			name:       "no command",
			wantCode:   cli.ExitUsage,
			wantStderr: "peephole: missing command\nrun 'peephole help' for usage\n",
		},
		{
			name:       "unknown command",
			args:       []string{"merge"},
			wantCode:   cli.ExitUsage,
			wantStderr: "peephole: unknown command \"merge\"\nrun 'peephole help' for usage\n",
		},
		{
			name:       "help with an argument",
			args:       []string{"help", "version"},
			wantCode:   cli.ExitUsage,
			wantStderr: "peephole: help takes no arguments, got \"version\"\nrun 'peephole help' for usage\n",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			code := cli.Run(t.Context(), test.args, &stdout, &stderr, testBuild)
			if code != test.wantCode {
				t.Errorf("exit code = %d, want %d", code, test.wantCode)
			}
			if stdout.String() != test.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), test.wantStdout)
			}
			if stderr.String() != test.wantStderr {
				t.Errorf("stderr = %q, want %q", stderr.String(), test.wantStderr)
			}
		})
	}
}

func TestRunHelp(t *testing.T) {
	t.Parallel()

	for _, flag := range []string{"help", "-h", "--help"} {
		t.Run(flag, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			code := cli.Run(t.Context(), []string{flag}, &stdout, &stderr, testBuild)
			if code != cli.ExitSuccess {
				t.Errorf("exit code = %d, want %d", code, cli.ExitSuccess)
			}
			for _, want := range []string{"Usage:", "peephole <command>", "version"} {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("usage is missing %q:\n%s", want, stdout.String())
				}
			}
			if stderr.Len() != 0 {
				t.Errorf("stderr = %q, want empty", stderr.String())
			}
		})
	}
}

func TestRunWriteFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		stdout     func() io.Writer
		stderr     func() io.Writer
		wantStderr string
	}{
		{
			name:       "stdout fails",
			args:       []string{"version"},
			stdout:     func() io.Writer { return failingWriter{} },
			stderr:     func() io.Writer { return &bytes.Buffer{} },
			wantStderr: "peephole: write output: disk full\n",
		},
		{
			name:   "stderr fails",
			args:   []string{"nonsense"},
			stdout: func() io.Writer { return &bytes.Buffer{} },
			stderr: func() io.Writer { return failingWriter{} },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			stderr := test.stderr()
			code := cli.Run(t.Context(), test.args, test.stdout(), stderr, testBuild)
			if code != cli.ExitFailure {
				t.Errorf("exit code = %d, want %d", code, cli.ExitFailure)
			}
			if buffer, ok := stderr.(*bytes.Buffer); ok && buffer.String() != test.wantStderr {
				t.Errorf("stderr = %q, want %q", buffer.String(), test.wantStderr)
			}
		})
	}
}

func ExampleRun() {
	var stdout, stderr bytes.Buffer
	code := cli.Run(context.Background(), []string{"version"}, &stdout, &stderr, testBuild)
	fmt.Print(stdout.String())
	fmt.Println(code)
	// Output:
	// peephole v1.2.3 (commit 0123abc, 2026-01-02T03:04:05Z, go1.27)
	// 0
}
