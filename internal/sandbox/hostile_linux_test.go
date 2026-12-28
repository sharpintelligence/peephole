package sandbox_test

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/sandbox"
)

var limits = sandbox.Limits{Memory: 1 << 30, Time: 20 * time.Second, Output: 1 << 20}

var buildHostile = sync.OnceValues(func() (string, error) {
	directory, err := os.MkdirTemp("", "hostile-")
	if err != nil {
		return "", err
	}
	program := filepath.Join(directory, "hostile")
	build := exec.CommandContext(context.Background(), "go", "build", "-o", program, "./testdata/hostile")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	output, err := build.CombinedOutput()
	return program, errors.Join(err, errors.New(string(output)))
})

func hostile(t *testing.T, arguments ...string) sandbox.Program {
	t.Helper()
	program, err := buildHostile()
	if _, missing := os.Stat(program); missing != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "inside"), []byte("allowed"), 0o600); err != nil {
		t.Fatal(err)
	}
	return sandbox.Program{Path: program, Arguments: arguments, Directory: directory, Environment: []string{"GIVEN=1"}}
}

func TestAProgramSeesOnlyWhatItIsGiven(t *testing.T) {
	t.Setenv("PEEPHOLE_SECRET", "do-not-show")

	output, err := sandbox.Run(t.Context(), hostile(t, "print", "hello"), limits)
	if err != nil || !strings.HasPrefix(string(output), "hello ") || !strings.Contains(string(output), "GIVEN=1") || strings.Contains(string(output), "do-not-show") {
		t.Errorf("output %q, %v", output, err)
	}
	if output, err = sandbox.Run(t.Context(), hostile(t, "read", "inside"), limits); err != nil || string(output) != "allowed" {
		t.Errorf("output %q, %v", output, err)
	}
}

func TestAHostileProgramIsConfined(t *testing.T) {
	t.Parallel()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("do-not-show"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		arguments []string
		want      string
	}{
		"reads another file":        {[]string{"read", secret}, "permission denied"},
		"reads a system file":       {[]string{"read", "/etc/passwd"}, "permission denied"},
		"reads the parent process":  {[]string{"read", "/proc/self/environ"}, "permission denied"},
		"climbs out of the folder":  {[]string{"read", "../../../../../../etc/passwd"}, "permission denied"},
		"lists another folder":      {[]string{"list", "/"}, "permission denied"},
		"writes into its folder":    {[]string{"write", "new"}, "permission denied"},
		"writes elsewhere":          {[]string{"write", "/tmp/new"}, "permission denied"},
		"connects with TCP":         {[]string{"tcp", listener.Addr().String()}, "operation not permitted"},
		"connects with UDP":         {[]string{"udp", "127.0.0.1:53"}, "operation not permitted"},
		"connects to a Unix socket": {[]string{"unix", "/var/run/docker.sock"}, "operation not permitted"},
		"resolves a name":           {[]string{"resolve", "registry.example"}, "stopped"},
		"starts another program":    {[]string{"execute", "/bin/sh"}, "permission denied"},
		"signals its parent":        {[]string{"kill", "-"}, "operation not permitted"},
		"signals a thread of it":    {[]string{"kill-thread", "-"}, "operation not permitted"},
		"lets a file signal it":     {[]string{"own-signal", "-"}, "operation not permitted"},
		"lets a file signal again":  {[]string{"own-signal-again", "-"}, "operation not permitted"},
		"chooses the signal":        {[]string{"choose-signal", "-"}, "operation not permitted"},
		"limits its parent":         {[]string{"limit-parent", "-"}, "operation not permitted"},
		"leaves its session":        {[]string{"leave-group", "-"}, "operation not permitted"},
		"leaves its group":          {[]string{"leave-group-again", "-"}, "operation not permitted"},
		"keeps shared memory":       {[]string{"share-memory", "-"}, "operation not permitted"},
		"becomes two processes":     {[]string{"fork", "-"}, "operation not permitted"},
		"makes a user namespace":    {[]string{"new-user", "-"}, "operation not permitted"},
		"starts itself":             {[]string{"execute", "/proc/self/exe"}, "stopped"},
		"traces its parent":         {[]string{"trace", "-"}, "operation not permitted"},
		"exhausts the memory":       {[]string{"grow", "-"}, "exit status 2"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			output, err := sandbox.Run(t.Context(), hostile(t, test.arguments...), limits)
			if !errors.Is(err, sandbox.ErrFailed) || !strings.Contains(err.Error(), test.want) || len(output) > 0 {
				t.Errorf("output %q, error %v, want %q", output, err, test.want)
			}
		})
	}
}

func TestAFailureKeepsBothEndsOfWhatTheProgramWrote(t *testing.T) {
	t.Parallel()

	const kept, framing = 4 << 10, len("stopped: first  last\n")
	for name, length := range map[string]int{
		"a short message":             100,
		"more than the first part":    kept + 1,
		"as much as both parts":       2*kept - framing,
		"one byte more than is kept":  2*kept - framing + 1,
		"much more than both parts":   100 * kept,
		"more than the output limits": 2 << 20,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			written := "stopped: first " + strings.Repeat("x", length) + " last\n"
			want := written
			if len(written) > 2*kept {
				want = written[:kept] + "\n[...]\n" + written[len(written)-kept:]
			}
			output, err := sandbox.Run(t.Context(), hostile(t, "complain", strconv.Itoa(length)), limits)
			if !errors.Is(err, sandbox.ErrFailed) || !strings.HasSuffix(err.Error(), "exit status 1: "+want) || len(output) > 0 {
				t.Errorf("output %q, error %v, want it to end with %d bytes: %q", output, err, len(want), want)
			}
		})
	}
}

func TestTimeAndOutputAreLimited(t *testing.T) {
	t.Parallel()

	short := limits
	short.Time = 500 * time.Millisecond
	started := time.Now()
	if _, err := sandbox.Run(t.Context(), hostile(t, "spin", "-"), short); !errors.Is(err, sandbox.ErrTimedOut) {
		t.Errorf("error = %v, want ErrTimedOut", err)
	}
	if _, err := sandbox.Run(t.Context(), hostile(t, "flood", "-"), limits); !errors.Is(err, sandbox.ErrOutputLimit) {
		t.Errorf("error = %v, want ErrOutputLimit", err)
	}
	if elapsed := time.Since(started); elapsed > limits.Time {
		t.Errorf("stopping took %s", elapsed)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := sandbox.Run(ctx, hostile(t, "spin", "-"), limits); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

func holdOutput(t *testing.T, directory string) *os.File {
	t.Helper()
	failure := errors.New("no process has the directory in its command line")
	for deadline := time.Now().Add(limits.Time); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		processes, err := filepath.Glob("/proc/[0-9]*/cmdline")
		if err != nil {
			t.Fatal(err)
		}
		for _, process := range processes {
			if line, err := os.ReadFile(process); err != nil || !strings.Contains(string(line), directory) {
				continue
			}
			output, err := os.OpenFile(filepath.Join(filepath.Dir(process), "fd", "1"), os.O_WRONLY, 0)
			if err == nil {
				return output
			}
			failure = err
		}
	}
	t.Fatalf("the output of the program could not be held open: %v", failure)
	return nil
}

func TestOutputThatArrivesLateIsNotAFailure(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		time, held time.Duration
		output     string
		want       error
	}{
		"within the time limit": {limits.Time, 1500 * time.Millisecond, "done", nil},
		"after the time limit":  {5 * time.Second, time.Minute, "", sandbox.ErrTimedOut},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			program := hostile(t, "wait")
			release := filepath.Join(program.Directory, "release")
			program.Arguments = append(program.Arguments, release)
			own := limits
			own.Time = test.time
			type result struct {
				output []byte
				err    error
			}
			finished := make(chan result, 1)
			go func() {
				output, err := sandbox.Run(t.Context(), program, own)
				finished <- result{output, err}
			}()
			held := holdOutput(t, program.Directory)
			t.Cleanup(func() { _ = held.Close() })
			defer time.AfterFunc(test.held, func() { _ = held.Close() }).Stop()
			if err := os.WriteFile(release, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if got := <-finished; string(got.output) != test.output || !errors.Is(got.err, test.want) {
				t.Errorf("output %q, error %v, want %q and %v", got.output, got.err, test.output, test.want)
			}
		})
	}
}
