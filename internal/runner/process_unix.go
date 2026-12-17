//go:build unix

package runner

import (
	"os/exec"
	"syscall"
)

const openWithoutWaiting = syscall.O_NONBLOCK

// killWholeGroup makes a timeout end the command and its process group. The
// returned function ends what is left of the group once the command has
// finished. A process that starts its own session is out of reach.
func killWholeGroup(command *exec.Cmd) (cleanUp func()) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	kill := func() error { return syscall.Kill(-command.Process.Pid, syscall.SIGKILL) }
	command.Cancel = kill
	return func() {
		if command.Process != nil {
			_ = kill()
		}
	}
}
