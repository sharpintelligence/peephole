// Package cli implements the peephole command line.
package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/sharpintelligence/peephole/internal/buildinfo"
	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/sandbox"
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
	serveCommand   = "serve"
	workerCommand  = "render-worker"
	configCommand  = "config"
	reportCommand  = "report"
	validateAction = "validate"
	configFlag     = "--config"
	helpCommand    = "help"
	shortHelpFlag  = "-h"
	longHelpFlag   = "--help"
)

const usageText = `peephole reviews dependency update pull requests and decides which are safe to merge.

Usage:
  peephole <command>

Commands:
  serve --config <file>             watch pull requests and report decisions
  render-worker [listen address]    render charts and kustomizations for another peephole
  report --config <file> [--week <week>]
                                    print the report of a week, like 2026-W07, "last" (the default) or "current"
  config validate --config <file>   check the configuration, its policy file and its signing keys
  token create --config <file> <name>   create a runner token and print it once
  token list --config <file>        list runner tokens without their secrets
  token revoke --config <file> <id> end a runner token at once
  checksum-log show --config <file> print the saved states of the Go checksum database and what contradicted them
  checksum-log set-aside --config <file> <key>
                                    stop comparing with the saved state of a key, and trust the next one
  run-reviewer --url <address> --token-file <file> -- <command>
                                    claim reviews and run a command for each
  scan-token                        create a token for a scan worker
  scan-worker --server <url> --token-file <file> --work-dir <directory>
                                    scan container images for a peephole server
  replay run --cases <directory> [--runs <n>] [--json <file>] [-- <command>]
                                    score the code checks and a reviewer on recorded updates
  replay report <file>...           compare the results of several runs
  replay capture --repository <owner/name> --number <n> --expect <outcome> --why <text> --output <directory>
                                    record a pull request as a case
  preview-fix --repository <owner/name> --number <n> [--commit <sha>]
                                    print the fix peephole would propose for a pull request, and write nothing
  version                           print the version, commit and commit time of this build
  help                              print this message

This build runs in shadow mode only: it decides and reports, and cannot merge.
`

// Run executes the command line in args, which must not include the program
// name, writes results to stdout and diagnostics to stderr, and returns the
// process exit code. The serve and run-reviewer commands run until ctx ends.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, build buildinfo.Info) int {
	if len(args) == 0 {
		return usageError(stderr, "missing command")
	}
	command, rest := args[0], args[1:]
	switch command {
	case versionCommand:
		return runVersion(rest, stdout, stderr, build)
	case serveCommand:
		return runServe(ctx, rest, stderr, build)
	case workerCommand:
		return runRenderWorker(ctx, rest, stderr)
	case sandbox.EnterCommand:
		return sandbox.Enter(strings.Join(rest, " "), stderr)
	case scanTokenCommand:
		return runScanToken(rest, stdout, stderr)
	case scanWorkerCommand:
		return runScanWorker(ctx, rest, stderr)
	case reportCommand:
		return runReport(ctx, rest, stdout, stderr)
	case configCommand:
		return runConfig(rest, stdout, stderr)
	case tokenCommand:
		return runToken(ctx, rest, stdout, stderr)
	case checksumLogCommand:
		return runChecksumLog(ctx, rest, stdout, stderr)
	case reviewerCommand:
		return runReviewer(ctx, rest, stderr)
	case replayCommand:
		return runReplay(ctx, rest, stdout, stderr, build)
	case previewFixCommand:
		return runPreviewFix(ctx, rest, stdout, stderr)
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

func runConfig(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != validateAction {
		return usageError(stderr, fmt.Sprintf("%s needs the action %s", configCommand, validateAction))
	}
	path, ok := configPath(args[1:])
	if !ok {
		return usageError(stderr, fmt.Sprintf("%s %s needs %s <file>", configCommand, validateAction, configFlag))
	}
	settings, rules, err := config.Load(path)
	if err != nil {
		return failure(stderr, err)
	}
	if settings.Fixes.Enabled {
		if _, err := keyrings(settings.Fixes.Keys); err != nil {
			return failure(stderr, err)
		}
	}
	return write(stdout, stderr, fmt.Sprintf("configuration is valid, policy %s\n", rules.Digest()))
}

func configPath(args []string) (string, bool) {
	joined := strings.Join(args, "=")
	path, found := strings.CutPrefix(joined, configFlag+"=")
	return path, found && path != ""
}

func failure(stderr io.Writer, err error) int {
	_, _ = fmt.Fprintf(stderr, "%s: %v\n", programName, err)
	return ExitFailure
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
