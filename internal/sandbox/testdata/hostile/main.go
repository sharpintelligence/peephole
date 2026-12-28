package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	blockSize   = 1 << 24
	dialTimeout = 2 * time.Second
	pollInterval = 10 * time.Millisecond
)

func asError(failure syscall.Errno) error {
	if failure == 0 {
		return nil
	}
	return failure
}

func main() {
	action, target := os.Args[1], os.Args[2]
	var err error
	switch action {
	case "print":
		fmt.Println(target, strings.Join(os.Environ(), " "))
	case "read":
		var content []byte
		content, err = os.ReadFile(target)
		fmt.Print(string(content))
	case "list":
		_, err = os.ReadDir(target)
	case "write":
		err = os.WriteFile(target, []byte("x"), 0o600)
	case "tcp", "udp", "unix":
		_, err = net.DialTimeout(action, target, dialTimeout)
	case "resolve":
		_, err = net.LookupHost(target)
	case "execute":
		err = exec.Command(target).Run()
	case "kill":
		err = syscall.Kill(os.Getppid(), syscall.SIGTERM)
	case "kill-thread":
		err = syscall.Tgkill(os.Getppid(), os.Getppid(), syscall.SIGTERM)
	case "own-signal", "own-signal-again", "choose-signal":
		const setOwner, chooseSignal, setOwnerAgain = 8, 10, 15
		command := map[string]uintptr{"own-signal": setOwner, "choose-signal": chooseSignal, "own-signal-again": setOwnerAgain}[action]
		_, _, failure := syscall.RawSyscall(syscall.SYS_FCNTL, 0, command, uintptr(os.Getppid()))
		err = asError(failure)
	case "limit-parent":
		_, _, failure := syscall.RawSyscall6(syscall.SYS_PRLIMIT64, uintptr(os.Getppid()), syscall.RLIMIT_NOFILE, 0, 0, 0, 0)
		err = asError(failure)
	case "leave-group":
		_, err = syscall.Setsid()
	case "leave-group-again":
		err = syscall.Setpgid(0, 0)
	case "share-memory":
		_, _, failure := syscall.RawSyscall(syscall.SYS_SHMGET, 0, blockSize, 0o1600)
		err = asError(failure)
	case "fork":
		_, _, failure := syscall.RawSyscall6(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
		err = asError(failure)
	case "new-user":
		_, _, failure := syscall.RawSyscall6(syscall.SYS_CLONE, syscall.CLONE_NEWUSER|uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
		err = asError(failure)
	case "trace":
		err = syscall.PtraceAttach(os.Getppid())
	case "complain":
		var length int
		if length, err = strconv.Atoi(target); err == nil {
			err = errors.New("first " + strings.Repeat("x", length) + " last")
		}
	case "grow":
		var blocks [][]byte
		for {
			block := make([]byte, blockSize)
			for index := range block {
				block[index] = 1
			}
			blocks = append(blocks, block)
		}
	case "wait":
		for err = os.ErrNotExist; errors.Is(err, os.ErrNotExist); time.Sleep(pollInterval) {
			_, err = os.Stat(target)
		}
		fmt.Print("done")
	case "spin":
		for {
			_ = action
		}
	case "flood":
		for {
			fmt.Println(strings.Repeat("x", blockSize))
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "stopped:", err)
		os.Exit(1)
	}
}
