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
		"!", "--", "-c", "CMD", "CMD-SHELL", "command", "do", "dumb-init", "elif", "else", "env", "eval", "exec", "if", "nice", "nohup",
		"sudo", "then", "time", "timeout", "tini", "until", "while", "xargs", "sh", "ash", "bash", "dash", "zsh",
	}
)

// Started returns what a command starts: the name in each place where a shell
// or a launcher expects a program, and every absolute path. Other words are
// left out, because ordinary arguments such as "info" are programs as well.
func Started(arguments []string) []string {
	var programs []string
	expected, launched := true, false
	for _, argument := range arguments {
		for _, word := range wordBoundary.Split(argument, -1) {
			if path.IsAbs(strings.TrimRight(word, ";|&()`")) {
				programs = append(programs, path.Clean(strings.Trim(word, ";|&()`")))
			}
		}
		if strings.ContainsAny(argument, " \n;|&") {
			for _, command := range commandEnd.Split(argument, -1) {
				programs = append(programs, startedBy(strings.Fields(command))...)
			}
			expected = false
			continue
		}
		if expected {
			programs = append(programs, argument)
		}
		launched = launched || isLauncher(argument)
		expected = isLauncher(argument) || expected && launched && (strings.HasPrefix(argument, "-") || startsNumber.MatchString(argument) || assignment.MatchString(argument))
	}
	slices.Sort(programs)
	return slices.Compact(programs)
}

func startedBy(words []string) []string {
	var programs []string
	for _, word := range words {
		word = strings.Trim(word, `"'`)
		if assignment.MatchString(word) || strings.HasPrefix(word, "-") && !isLauncher(word) || startsNumber.MatchString(word) {
			continue
		}
		programs = append(programs, word)
		if !isLauncher(word) {
			break
		}
	}
	return programs
}

func isLauncher(word string) bool {
	return slices.Contains(launchers, word) || slices.Contains(launchers, path.Base(word))
}
