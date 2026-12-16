//go:build !unix

package runner

import "os/exec"

func killWholeGroup(*exec.Cmd) (cleanUp func()) { return func() {} }
