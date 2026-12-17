package sandbox

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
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

	syscallNumberOffset  = 0
	architectureOffset   = 4
	firstArgumentOffset  = 16
	secondArgumentOffset = 24
	ownProcess           = 0
	loadWord             = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	jumpEqual            = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	jumpAnySet           = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
	answer               = unix.BPF_RET | unix.BPF_K

	openFiles = 256
)

var (
	architectures      = map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}
	signallingCommands = []uint32{unix.F_SETOWN, unix.F_SETOWN_EX, unix.F_SETSIG}
	allowedSyscalls    = []uint32{
		unix.SYS_READ, unix.SYS_WRITE, unix.SYS_READV, unix.SYS_WRITEV, unix.SYS_PREAD64, unix.SYS_PWRITE64, unix.SYS_CLOSE, unix.SYS_LSEEK,
		unix.SYS_OPENAT, unix.SYS_FSTAT, unix.SYS_NEWFSTATAT, unix.SYS_STATX, unix.SYS_READLINKAT, unix.SYS_FACCESSAT, unix.SYS_FACCESSAT2,
		unix.SYS_GETDENTS64, unix.SYS_GETCWD, unix.SYS_DUP, unix.SYS_DUP3, unix.SYS_PIPE2, unix.SYS_FADVISE64,
		unix.SYS_MMAP, unix.SYS_MUNMAP, unix.SYS_MPROTECT, unix.SYS_MADVISE, unix.SYS_MINCORE, unix.SYS_BRK, unix.SYS_MREMAP,
		unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_SIGALTSTACK,
		unix.SYS_EXECVE, unix.SYS_EXIT, unix.SYS_EXIT_GROUP, unix.SYS_FUTEX, unix.SYS_SET_TID_ADDRESS, unix.SYS_SET_ROBUST_LIST, unix.SYS_RSEQ,
		unix.SYS_NANOSLEEP, unix.SYS_CLOCK_NANOSLEEP, unix.SYS_CLOCK_GETTIME, unix.SYS_GETTIMEOFDAY, unix.SYS_SCHED_YIELD, unix.SYS_SCHED_GETAFFINITY,
		unix.SYS_TIMER_CREATE, unix.SYS_TIMER_SETTIME, unix.SYS_TIMER_DELETE, unix.SYS_SETITIMER,
		unix.SYS_EPOLL_CREATE1, unix.SYS_EPOLL_CTL, unix.SYS_EPOLL_PWAIT, unix.SYS_EVENTFD2, unix.SYS_PPOLL,
		unix.SYS_GETRANDOM, unix.SYS_UNAME, unix.SYS_SYSINFO, unix.SYS_PRCTL, unix.SYS_GETRLIMIT,
		unix.SYS_GETPID, unix.SYS_GETPPID, unix.SYS_GETTID, unix.SYS_GETUID, unix.SYS_GETEUID, unix.SYS_GETGID, unix.SYS_GETEGID,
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
	path, err := unix.BytePtrFromString(wanted.Path)
	if err != nil {
		return err
	}
	arguments, err := syscall.SlicePtrFromStrings(append([]string{wanted.Path}, wanted.Arguments...))
	if err != nil {
		return err
	}
	environment, err := syscall.SlicePtrFromStrings(wanted.Environment)
	if err != nil {
		return err
	}
	for resource, limit := range map[int]uint64{
		unix.RLIMIT_CORE: 0, unix.RLIMIT_FSIZE: 0, unix.RLIMIT_NOFILE: openFiles, unix.RLIMIT_CPU: wanted.CPUSeconds,
	} {
		if err := syscall.Setrlimit(resource, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
			return fmt.Errorf("limit resources: %w", err)
		}
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	memory := unix.Rlimit{Cur: wanted.Memory, Max: wanted.Memory}
	debug.SetGCPercent(-1)
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0); err != nil {
		return fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	return limitMemoryAndStart(&memory, path, &arguments[0], &environment[0])
}

func limitMemoryAndStart(memory *unix.Rlimit, path *byte, arguments, environment **byte) error {
	if _, _, failure := unix.RawSyscall6(unix.SYS_PRLIMIT64, ownProcess, unix.RLIMIT_DATA, uintptr(unsafe.Pointer(memory)), 0, 0, 0); failure != 0 {
		return failure
	}
	_, _, failure := unix.RawSyscall(unix.SYS_EXECVE, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(arguments)), uintptr(unsafe.Pointer(environment)))
	return failure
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
	allow := unix.SockFilter{Code: answer, K: unix.SECCOMP_RET_ALLOW}
	filter := []unix.SockFilter{
		{Code: loadWord, K: architectureOffset},
		{Code: jumpEqual, K: expected, Jt: 1},
		{Code: answer, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: loadWord, K: syscallNumberOffset},
	}
	for _, number := range append(slices.Clone(allowedSyscalls), platformSyscalls...) {
		filter = append(filter, unix.SockFilter{Code: jumpEqual, K: number, Jf: 1}, allow)
	}
	filter = append(filter, unix.SockFilter{Code: jumpEqual, K: unix.SYS_FCNTL, Jf: uint8(len(signallingCommands))*2 + 2}, unix.SockFilter{Code: loadWord, K: secondArgumentOffset})
	for _, command := range signallingCommands {
		filter = append(filter, unix.SockFilter{Code: jumpEqual, K: command, Jf: 1}, unix.SockFilter{Code: answer, K: refuse})
	}
	filter = append(filter, allow)
	return append(filter,
		unix.SockFilter{Code: jumpEqual, K: unix.SYS_CLONE3, Jf: 1},
		unix.SockFilter{Code: answer, K: uint32(unix.SECCOMP_RET_ERRNO | unix.ENOSYS)},
		unix.SockFilter{Code: jumpEqual, K: unix.SYS_CLONE, Jf: 3},
		unix.SockFilter{Code: loadWord, K: firstArgumentOffset},
		unix.SockFilter{Code: jumpAnySet, K: unix.CLONE_THREAD, Jt: 8},
		unix.SockFilter{Code: answer, K: refuse},
		unix.SockFilter{Code: jumpEqual, K: unix.SYS_TGKILL, Jt: 2},
		unix.SockFilter{Code: jumpEqual, K: unix.SYS_PRLIMIT64, Jt: 1},
		unix.SockFilter{Code: answer, K: refuse},
		unix.SockFilter{Code: loadWord, K: firstArgumentOffset},
		unix.SockFilter{Code: jumpEqual, K: process, Jt: 2},
		unix.SockFilter{Code: jumpEqual, K: ownProcess, Jt: 1},
		unix.SockFilter{Code: answer, K: refuse},
		allow,
	), nil
}
