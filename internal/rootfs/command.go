package rootfs

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

var (
	commandEnd   = regexp.MustCompile("[;|&()\n`]+")
	wordBoundary = regexp.MustCompile("[\\s\"'<>=,{}$]+")
	assignment   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	startsNumber = regexp.MustCompile(`^\d`)

	// launchers are followed by the program that matters as well.
	launchers = []string{
		"!", "--", "-c", "CMD", "CMD-SHELL", "command", "do", "dumb-init", "elif", "else", "env", "eval", "exec", "gosu", "if", "nice", "nohup",
		"setpriv", "su-exec", "sudo", "then", "time", "timeout", "tini", "until", "while", "xargs", "sh", "ash", "bash", "dash", "zsh",
	}

	// userLaunchers take the name of a user before the program.
	userLaunchers = []string{"gosu", "su-exec"}

	// valueFlags are options of launchers whose value is the next argument.
	valueFlags = []string{"-u", "--reuid", "--regid", "--ruid", "--euid", "--rgid", "--egid", "--groups", "--inh-caps", "--ambient-caps", "--bounding-set"}
)

// Started returns what a command starts: the name in each place where a shell
// or a launcher expects a program, and every absolute path. Other words are
// left out, because ordinary arguments such as "info" are programs as well. A
// path relative to the working directory starts with "./".
func Started(arguments []string) []string {
	var programs []string
	position := launch{expected: true}
	for _, argument := range arguments {
		for _, word := range wordBoundary.Split(argument, -1) {
			if word = strings.Trim(word, ";|&()`"); path.IsAbs(word) {
				programs = append(programs, path.Clean(word))
			}
		}
		if !strings.ContainsAny(argument, " \n;|&") {
			if position.starts(argument) {
				programs = append(programs, relative(argument))
			}
			continue
		}
		for _, command := range commandEnd.Split(argument, -1) {
			inner := launch{expected: true}
			for _, word := range strings.Fields(command) {
				if word = strings.Trim(word, `"'`); inner.starts(word) {
					programs = append(programs, relative(word))
				}
			}
		}
		position = launch{}
	}
	slices.Sort(programs)
	return slices.Compact(programs)
}

func relative(program string) string {
	if strings.Contains(program, "/") && !path.IsAbs(program) && !strings.Contains(program, "$") {
		return "./" + path.Clean(program)
	}
	return program
}

// launch follows the words of one command. The next word is a program if it
// is expected, and the value of an option or the name of a user if skip is set.
type launch struct {
	expected bool
	launched bool
	skip     bool
}

func (l *launch) starts(word string) bool {
	if l.skip {
		l.skip = false
		return false
	}
	expected := l.expected
	if isLauncher(word) {
		*l = launch{expected: true, launched: true, skip: slices.Contains(userLaunchers, path.Base(word))}
		return expected
	}
	switch {
	case strings.HasPrefix(word, "-"):
		l.expected = expected && l.launched
		l.skip = l.expected && slices.Contains(valueFlags, word)
		return false
	case assignment.MatchString(word), startsNumber.MatchString(word) && l.launched:
		return false
	default:
		l.expected = false
		return expected
	}
}

func isLauncher(word string) bool {
	return slices.Contains(launchers, word) || slices.Contains(launchers, path.Base(word))
}
