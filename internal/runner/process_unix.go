//go:build unix

package runner

import (
	"os/exec"
	"syscall"
)

// killWholeGroup makes a timeout end everything the command started. The
// returned function ends what is left once the command has finished.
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
