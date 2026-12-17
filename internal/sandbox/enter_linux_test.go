package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func onOwnThread(run func()) {
	finished := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer close(finished)
		run()
	}()
	<-finished
}

func TestRestrictFiles(t *testing.T) {
	t.Parallel()

	allowed, other := t.TempDir(), t.TempDir()
	for _, directory := range []string{allowed, other} {
		if err := os.WriteFile(filepath.Join(directory, "file"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	onOwnThread(func() {
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			t.Error(err)
			return
		}
		if err := restrictFiles(confinement{Path: self, Directory: allowed}); err != nil {
			t.Error(err)
			return
		}
		if _, err := os.ReadFile(filepath.Join(allowed, "file")); err != nil {
			t.Errorf("a file in the directory: %v", err)
		}
		if _, err := os.ReadFile(filepath.Join(other, "file")); !errors.Is(err, os.ErrPermission) {
			t.Errorf("a file elsewhere: error = %v, want a refusal", err)
		}
		if err := restrictFiles(confinement{Path: self, Directory: filepath.Join(other, "missing")}); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("error = %v, want not found", err)
		}
	})
}

func TestHandledAccessFollowsTheKernel(t *testing.T) {
	t.Parallel()

	oldest, newest := handledAccess(1), handledAccess(scopeVersion)
	if oldest.Handled_access_fs != firstAccess || oldest.Scoped != 0 {
		t.Errorf("version 1 handles %x and %x", oldest.Handled_access_fs, oldest.Scoped)
	}
	if newest.Handled_access_fs&unix.LANDLOCK_ACCESS_FS_TRUNCATE == 0 || newest.Scoped&unix.LANDLOCK_SCOPE_SIGNAL == 0 {
		t.Errorf("version %d handles %x and %x", scopeVersion, newest.Handled_access_fs, newest.Scoped)
	}
}

func TestTheFilterNeedsAKnownArchitecture(t *testing.T) {
	t.Parallel()

	if _, err := syscallFilter("sparc", 1); !errors.Is(err, ErrUnsupported) {
		t.Errorf("error = %v, want ErrUnsupported", err)
	}
	for architecture := range architectures {
		if filter, err := syscallFilter(architecture, 1); err != nil || len(filter) < len(allowedSyscalls) {
			t.Errorf("%s: %d instructions, %v", architecture, len(filter), err)
		}
	}
}
