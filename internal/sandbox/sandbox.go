// Package sandbox runs a program that handles hostile input. The program can
// read one directory and nothing else, cannot write, open a socket or start
// another program, and has fixed limits on memory, time and output. The
// kernel enforces all of it. Where it cannot, nothing runs.
package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"
)

// EnterCommand is the first argument with which the calling program starts
// itself again. Its main function must pass the second one to Enter.
const EnterCommand = "sandbox-enter"

const (
	maxErrorBytes   = 4 << 10
	cutMark         = "\n[...]\n"
	processorCount  = 2
	percent         = 100
	softMemoryShare = 75
	safetyFactor    = 2
)

var (
	// ErrUnsupported means the kernel cannot enforce the restrictions.
	ErrUnsupported = errors.New("this system cannot confine a program: Linux 5.13 or later with Landlock and seccomp is needed")
	// ErrTimedOut means the program was stopped after its time was over.
	ErrTimedOut = errors.New("the program took too long")
	// ErrOutputLimit means the program wrote more than it may.
	ErrOutputLimit = errors.New("the program wrote too much")
	// ErrToolMissing means the program is not installed.
	ErrToolMissing = errors.New("the program is not installed")
	// ErrFailed means the program ended with an error.
	ErrFailed = errors.New("the program failed")
)

// Limits of one run.
type Limits struct {
	Memory int64
	Time   time.Duration
	Output int64
}

// Program is what to run. Directory is the working directory and the only one it can read.
type Program struct {
	Path        string
	Arguments   []string
	Environment []string
	Directory   string
}

type confinement struct {
	Path        string   `json:"path"`
	Arguments   []string `json:"arguments"`
	Directory   string   `json:"directory"`
	Memory      uint64   `json:"memory"`
	CPUSeconds  uint64   `json:"cpu_seconds"`
	Environment []string `json:"environment"`
}

// Run starts the program, waits for it and returns what it wrote. The error
// of a program that failed holds the first and the last 4 KiB of what it wrote
// to standard error, with a line of its own between them where text is left
// out. Once the program has ended or was stopped, Run waits for the rest of its
// output, at most as long as the time limit once more, so a busy machine cuts
// nothing off. Run therefore returns at the latest after twice the time limit.
func Run(ctx context.Context, program Program, limits Limits) ([]byte, error) {
	if information, err := os.Stat(program.Path); err != nil || information.IsDir() {
		return nil, fmt.Errorf("%w: %s", ErrToolMissing, filepath.Base(program.Path))
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	directory, err := filepath.EvalSymlinks(program.Directory)
	if err != nil {
		return nil, err
	}
	settings, err := json.Marshal(confinement{
		Path: program.Path, Arguments: program.Arguments, Directory: directory,
		Memory: uint64(max(limits.Memory, 0)), CPUSeconds: uint64(max(limits.Time.Seconds(), 1)) * safetyFactor,
		Environment: append([]string{
			"GOMEMLIMIT=" + strconv.FormatInt(limits.Memory/percent*softMemoryShare, 10),
			"GOMAXPROCS=" + strconv.Itoa(processorCount),
		}, program.Environment...),
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeoutCause(ctx, limits.Time, ErrTimedOut)
	defer cancel()
	output := &limitedBuffer{limit: limits.Output, full: cancel}
	messages := &endsBuffer{limit: maxErrorBytes}
	command := exec.CommandContext(ctx, self, EnterCommand, string(settings))
	command.Dir, command.Env = directory, []string{}
	command.Stdout, command.Stderr = output, messages
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error { return syscall.Kill(-command.Process.Pid, syscall.SIGKILL) }
	command.WaitDelay = limits.Time
	err = command.Run()
	switch {
	case output.exceeded:
		return nil, ErrOutputLimit
	case ctx.Err() != nil:
		return nil, context.Cause(ctx)
	case command.ProcessState != nil && command.ProcessState.ExitCode() == unsupportedExit:
		return nil, ErrUnsupported
	case err != nil:
		return nil, fmt.Errorf("%w: %w: %s", ErrFailed, err, messages)
	}
	return output.content.Bytes(), nil
}

const unsupportedExit = 78

// Enter restricts the current process and replaces it with the program
// described by settings. It returns an exit code only if that fails.
func Enter(settings string, stderr io.Writer) int {
	var wanted confinement
	if err := json.Unmarshal([]byte(settings), &wanted); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	err := enter(wanted)
	_, _ = fmt.Fprintln(stderr, err)
	if errors.Is(err, ErrUnsupported) {
		return unsupportedExit
	}
	return 1
}

type limitedBuffer struct {
	content  bytes.Buffer
	limit    int64
	exceeded bool
	full     func()
}

func (b *limitedBuffer) Write(data []byte) (int, error) {
	room := max(b.limit-int64(b.content.Len()), 0)
	if int64(len(data)) > room {
		b.exceeded = true
		b.full()
		b.content.Write(data[:room])
		return len(data), nil
	}
	return b.content.Write(data)
}

type endsBuffer struct {
	first, last []byte
	limit       int
	isCut       bool
}

func (b *endsBuffer) Write(data []byte) (int, error) {
	fitting := min(len(data), b.limit-len(b.first))
	b.first = append(b.first, data[:fitting]...)
	b.last = append(b.last, data[fitting:]...)
	if surplus := len(b.last) - b.limit; surplus > 0 {
		b.last, b.isCut = slices.Delete(b.last, 0, surplus), true
	}
	return len(data), nil
}

func (b *endsBuffer) String() string {
	if b.isCut {
		return string(b.first) + cutMark + string(b.last)
	}
	return string(b.first) + string(b.last)
}
