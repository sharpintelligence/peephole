// Package programtest writes programs that a test runs.
package programtest

import (
	"os"
	"syscall"
	"testing"
)

const mode = 0o700

// Write creates a program. No other test can start a process while the file is
// open for writing: that process would inherit the open file, and Linux refuses
// to run a program that someone can still write to.
func Write(t *testing.T, path, content string) {
	t.Helper()
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}
