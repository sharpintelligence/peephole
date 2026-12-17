package sandbox_test

import (
	"bytes"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/sandbox"
)

func TestEnterRefusesMalformedSettings(t *testing.T) {
	t.Parallel()

	var messages bytes.Buffer
	if code := sandbox.Enter("{", &messages); code != 1 || messages.Len() == 0 {
		t.Errorf("exit code %d, message %q", code, messages.String())
	}
}

func TestNothingRunsWithoutTheProgram(t *testing.T) {
	t.Parallel()

	for _, path := range []string{"/nonexistent/helm", t.TempDir()} {
		_, err := sandbox.Run(t.Context(), sandbox.Program{Path: path, Directory: t.TempDir()}, sandbox.Limits{Time: time.Second})
		if !errors.Is(err, sandbox.ErrToolMissing) || strings.Contains(err.Error(), "/nonexistent") {
			t.Errorf("%s: error = %v, want ErrToolMissing without the path", path, err)
		}
	}
}

func TestNothingRunsWhereTheKernelCannotConfine(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "linux" {
		t.Skip("Linux can confine programs")
	}
	_, err := sandbox.Run(t.Context(), sandbox.Program{Path: "/bin/ls", Directory: t.TempDir()}, sandbox.Limits{Time: time.Minute, Output: 1 << 20})
	if !errors.Is(err, sandbox.ErrUnsupported) {
		t.Errorf("error = %v, want ErrUnsupported", err)
	}
}
