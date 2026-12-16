// Package cli implements the peephole command line.
package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/sharpintelligence/peephole/internal/buildinfo"
)

// Exit codes returned by Run.
const (
	ExitSuccess = 0
	ExitFailure = 1
	ExitUsage   = 2
)

const (
	programName    = "peephole"
	versionCommand = "version"
	helpCommand    = "help"
	shortHelpFlag  = "-h"
	longHelpFlag   = "--help"
)

const usageText = `peephole reviews dependency update pull requests and decides which are safe to merge.

Usage:
  peephole <command>

Commands:
  version   print the version, commit and commit time of this build
  help      print this message

This build cannot review pull requests yet.
`

// Run executes the command line in args, which must not include the program
// name, writes results to stdout and diagnostics to stderr, and returns the
// process exit code.
func Run(args []string, stdout, stderr io.Writer, build buildinfo.Info) int {
	if len(args) == 0 {
		return usageError(stderr, "missing command")
	}
	command, rest := args[0], args[1:]
	switch command {
	case versionCommand:
		return runVersion(rest, stdout, stderr, build)
	case helpCommand, shortHelpFlag, longHelpFlag:
		return runHelp(rest, stdout, stderr)
	default:
		return usageError(stderr, fmt.Sprintf("unknown command %q", command))
	}
}

func runVersion(args []string, stdout, stderr io.Writer, build buildinfo.Info) int {
	if len(args) > 0 {
		return usageError(stderr, fmt.Sprintf("%s takes no arguments, got %s", versionCommand, quoteAll(args)))
	}
	return write(stdout, stderr, build.String()+"\n")
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		return usageError(stderr, fmt.Sprintf("%s takes no arguments, got %s", helpCommand, quoteAll(args)))
	}
	return write(stdout, stderr, usageText)
}

func usageError(stderr io.Writer, message string) int {
	hint := fmt.Sprintf("%s: %s\nrun '%s %s' for usage\n", programName, message, programName, helpCommand)
	if _, err := io.WriteString(stderr, hint); err != nil {
		return ExitFailure
	}
	return ExitUsage
}

func write(stdout, stderr io.Writer, text string) int {
	if _, err := io.WriteString(stdout, text); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: write output: %v\n", programName, err)
		return ExitFailure
	}
	return ExitSuccess
}

func quoteAll(values []string) string {
	quoted := make([]string, len(values))
	for index, value := range values {
		quoted[index] = fmt.Sprintf("%q", value)
	}
	return strings.Join(quoted, " ")
}
