package sandbox

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	programAccess = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE
	readAccess    = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
	firstAccess   = unix.LANDLOCK_ACCESS_FS_MAKE_SYM<<1 - 1

	referVersion    = 2
	truncateVersion = 3
	deviceVersion   = 5
	scopeVersion    = 6

	syscallNumberOffset = 0
	architectureOffset  = 4
	firstArgumentOffset = 16
	toAllow             = 3
	foreignSyscallBit   = 0x40000000
	loadWord            = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	jumpEqual           = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	jumpAtLeast         = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
	answer              = unix.BPF_RET | unix.BPF_K

	openFiles = 256
)

var (
	architectures  = map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}
	deniedSyscalls = []uint32{
		unix.SYS_SOCKET, unix.SYS_SOCKETPAIR, unix.SYS_CONNECT, unix.SYS_BIND, unix.SYS_LISTEN, unix.SYS_IO_URING_SETUP,
		unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_PIDFD_OPEN, unix.SYS_PIDFD_GETFD, unix.SYS_PIDFD_SEND_SIGNAL,
		unix.SYS_KILL, unix.SYS_TKILL, unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_TGSIGQUEUEINFO,
		unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_MOUNT, unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN, unix.SYS_USERFAULTFD,
		unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY, unix.SYS_MEMFD_CREATE,
	}
)

func enter(wanted confinement) error {
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	if err := restrictFiles(wanted); err != nil {
		return err
	}
	filter, err := syscallFilter(runtime.GOARCH, uint32(os.Getpid()))
	if err != nil {
		return err
	}
	for resource, limit := range map[int]uint64{
		unix.RLIMIT_CORE: 0, unix.RLIMIT_FSIZE: 0, unix.RLIMIT_NOFILE: openFiles, unix.RLIMIT_CPU: wanted.CPUSeconds, unix.RLIMIT_DATA: wanted.Memory,
	} {
		if err := syscall.Setrlimit(resource, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
			return fmt.Errorf("limit resources: %w", err)
		}
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0); err != nil {
		return fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	return syscall.Exec(wanted.Path, append([]string{wanted.Path}, wanted.Arguments...), wanted.Environment)
}

func restrictFiles(wanted confinement) error {
	supported, _, failure := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if failure != 0 {
		return fmt.Errorf("%w: %w", ErrUnsupported, failure)
	}
	attributes := handledAccess(int(supported))
	ruleset, _, failure := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attributes)), unsafe.Sizeof(attributes), 0)
	if failure != 0 {
		return fmt.Errorf("%w: %w", ErrUnsupported, failure)
	}
	for path, access := range map[string]uint64{wanted.Path: programAccess, wanted.Directory: readAccess} {
		if err := allow(ruleset, path, access); err != nil {
			return err
		}
	}
	if _, _, failure = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0, 0); failure != 0 {
		return fmt.Errorf("%w: %w", ErrUnsupported, failure)
	}
	return nil
}

func handledAccess(supported int) unix.LandlockRulesetAttr {
	attributes := unix.LandlockRulesetAttr{Handled_access_fs: firstAccess}
	for version, access := range map[int]uint64{
		referVersion: unix.LANDLOCK_ACCESS_FS_REFER, truncateVersion: unix.LANDLOCK_ACCESS_FS_TRUNCATE, deviceVersion: unix.LANDLOCK_ACCESS_FS_IOCTL_DEV,
	} {
		if supported >= version {
			attributes.Handled_access_fs |= access
		}
	}
	if supported >= scopeVersion {
		attributes.Scoped = unix.LANDLOCK_SCOPE_SIGNAL | unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
	}
	return attributes
}

func allow(ruleset uintptr, path string, access uint64) error {
	opened, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = unix.Close(opened) }()
	rule := unix.LandlockPathBeneathAttr{Allowed_access: access, Parent_fd: int32(opened)}
	if _, _, failure := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, ruleset, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); failure != 0 {
		return fmt.Errorf("allow %s: %w", path, failure)
	}
	return nil
}

func syscallFilter(architecture string, process uint32) ([]unix.SockFilter, error) {
	expected, known := architectures[architecture]
	if !known {
		return nil, fmt.Errorf("%w: %s", ErrUnsupported, architecture)
	}
	refuse := uint32(unix.SECCOMP_RET_ERRNO | unix.EPERM)
	filter := []unix.SockFilter{
		{Code: loadWord, K: architectureOffset},
		{Code: jumpEqual, K: expected, Jt: 1},
		{Code: answer, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: loadWord, K: syscallNumberOffset},
		{Code: jumpAtLeast, K: foreignSyscallBit, Jf: 1},
		{Code: answer, K: refuse},
	}
	for _, number := range deniedSyscalls {
		filter = append(filter, unix.SockFilter{Code: jumpEqual, K: number, Jf: 1}, unix.SockFilter{Code: answer, K: refuse})
	}
	return append(filter,
		unix.SockFilter{Code: jumpEqual, K: unix.SYS_TGKILL, Jf: toAllow},
		unix.SockFilter{Code: loadWord, K: firstArgumentOffset},
		unix.SockFilter{Code: jumpEqual, K: process, Jt: 1},
		unix.SockFilter{Code: answer, K: refuse},
		unix.SockFilter{Code: answer, K: unix.SECCOMP_RET_ALLOW},
	), nil
}
