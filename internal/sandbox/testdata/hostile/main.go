package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const (
	blockSize   = 1 << 24
	dialTimeout = 2 * time.Second
)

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
	case "trace":
		err = syscall.PtraceAttach(os.Getppid())
	case "grow":
		var blocks [][]byte
		for {
			block := make([]byte, blockSize)
			for index := range block {
				block[index] = 1
			}
			blocks = append(blocks, block)
		}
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
