//go:build !unix

package runner

import "os/exec"

const openWithoutWaiting = 0

func killWholeGroup(*exec.Cmd) (cleanUp func()) { return func() {} }
