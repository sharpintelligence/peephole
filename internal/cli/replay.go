package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/buildinfo"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/privatehttp"
	"github.com/sharpintelligence/peephole/internal/replay"
	"github.com/sharpintelligence/peephole/internal/runner"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	replayCommand     = "replay"
	runAction         = "run"
	reportAction      = "report"
	captureAction     = "capture"
	publicGitHub      = "https://api.github.com"
	resultMode        = 0o600
	temporaryResult   = ".peephole-result-*"
	singleRun         = 1
	captureTimeout    = 5 * time.Minute
	listSeparator     = ","
	replayNeeds       = replayCommand + " needs " + runAction + ", " + reportAction + " or " + captureAction
	replayRunNeeds    = replayCommand + " " + runAction + " needs --cases <directory> and, to review them, -- <command>"
	replayReportNeeds = replayCommand + " " + reportAction + " needs result files"
	captureNeeds      = replayCommand + " " + captureAction + " needs --repository <owner/name> --number <n> --expect <hold|needs-person|merge> --why <text> --output <directory>, and unless merge is expected --caught-by code with --reason <code> and optionally --objection, or --caught-by reviewer with --objection <question>=<answer>@<source>"
)

var tokenVariables = []string{"GH_TOKEN", "GITHUB_TOKEN"}

func runReplay(ctx context.Context, args []string, stdout, stderr io.Writer, build buildinfo.Info) int {
	if len(args) == 0 {
		return usageError(stderr, replayNeeds)
	}
	switch args[0] {
	case runAction:
		return replayRun(ctx, args[1:], stdout, stderr, build)
	case reportAction:
		return replayReport(args[1:], stdout, stderr)
	case captureAction:
		return replayCapture(ctx, args[1:], stdout, stderr)
	default:
		return usageError(stderr, replayNeeds)
	}
}

type replayRunFlags struct {
	cases, policy, only, label, output string
	runs                               int
	alone, unusedNotes                 bool
	timeout                            time.Duration
	passed                             []string
	command                            []string
}

func parseReplayRun(args []string) (replayRunFlags, error) {
	var parsed replayRunFlags
	flags := newFlags(replayCommand + " " + runAction)
	flags.StringVar(&parsed.cases, "cases", "", "")
	flags.StringVar(&parsed.policy, "policy", "", "")
	flags.StringVar(&parsed.only, "only", "", "")
	flags.StringVar(&parsed.label, "label", "", "")
	flags.StringVar(&parsed.output, "json", "", "")
	flags.IntVar(&parsed.runs, "runs", singleRun, "")
	flags.BoolVar(&parsed.alone, "reviewer-alone", false, "")
	flags.BoolVar(&parsed.unusedNotes, "allow-unused-notes", false, "")
	flags.DurationVar(&parsed.timeout, "timeout", defaultTimeout, "")
	passEnvFlag(flags, &parsed.passed)
	if err := flags.Parse(args); err != nil {
		return parsed, err
	}
	parsed.command = flags.Args()
	if parsed.cases == "" || parsed.runs < singleRun || parsed.timeout <= 0 {
		return parsed, errors.New(replayRunNeeds)
	}
	if parsed.policy == "" {
		parsed.policy = filepath.Join(parsed.cases, replay.PolicyName)
	}
	return parsed, nil
}

func passEnvFlag(flags *flag.FlagSet, passed *[]string) {
	flags.Func("pass-env", "", func(name string) error {
		*passed = append(*passed, name)
		return nil
	})
}

func replayRun(ctx context.Context, args []string, stdout, stderr io.Writer, build buildinfo.Info) int {
	parsed, err := parseReplayRun(args)
	if err != nil {
		return usageError(stderr, err.Error())
	}
	rehearsals, rules, err := prepareReplay(ctx, parsed)
	if err != nil {
		return failure(stderr, err)
	}
	options := replay.Options{
		Label: parsed.label, Runs: parsed.runs, Alone: parsed.alone, Timeout: parsed.timeout, Policy: rules.Digest(), Build: build.Version + " " + build.Commit, Now: time.Now,
	}
	if len(parsed.command) > 0 {
		options.Reviewer, err = runner.New(runner.Options{
			Command: parsed.command, PassEnv: parsed.passed, Timeout: parsed.timeout, Output: stderr, Logger: slog.New(slog.NewJSONHandler(stderr, nil)),
		})
		if err != nil {
			return failure(stderr, err)
		}
	}
	options.Save = func(result replay.Result) error { return saveResult(parsed.output, result) }
	result, err := replay.Run(ctx, rehearsals, options)
	if code := write(stdout, stderr, replay.Table(result)); code != ExitSuccess {
		return code
	}
	if err != nil {
		return failure(stderr, err)
	}
	if surprises := result.CodeSurprises(); len(surprises) > 0 {
		return failure(stderr, fmt.Errorf("the code checks did not do what these cases say: %s", strings.Join(surprises, ", ")))
	}
	return ExitSuccess
}

func readPolicy(path string) (*policy.Policy, error) {
	text, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	rules, err := policy.Parse(text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return rules, nil
}

func prepareReplay(ctx context.Context, parsed replayRunFlags) ([]*replay.Rehearsal, *policy.Policy, error) {
	rules, err := readPolicy(parsed.policy)
	if err != nil {
		return nil, nil, err
	}
	var only []string
	if parsed.only != "" {
		only = strings.Split(parsed.only, listSeparator)
	}
	cases, err := replay.LoadAll(ctx, parsed.cases, only)
	if err != nil {
		return nil, nil, err
	}
	rehearse := replay.Rehearse
	if parsed.unusedNotes {
		rehearse = replay.RehearseUnderAnotherPolicy
	}
	var rehearsals []*replay.Rehearsal
	var problems []error
	for _, recorded := range cases {
		rehearsal, err := rehearse(ctx, recorded, rules)
		problems = append(problems, err)
		rehearsals = append(rehearsals, rehearsal)
	}
	return rehearsals, rules, errors.Join(problems...)
}

// saveResult replaces the file in one step, so that an interrupted run leaves
// a complete result behind.
func saveResult(path string, result replay.Result) error {
	if path == "" {
		return nil
	}
	encoded, err := replay.Encode(result)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), temporaryResult)
	if err != nil {
		return err
	}
	_, err = temporary.Write(encoded)
	err = errors.Join(err, temporary.Chmod(resultMode), temporary.Close())
	if err == nil {
		err = os.Rename(temporary.Name(), path)
	}
	if err != nil {
		_ = os.Remove(temporary.Name())
	}
	return err
}

func replayReport(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usageError(stderr, replayReportNeeds)
	}
	var results []replay.Result
	for _, path := range args {
		data, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			return failure(stderr, err)
		}
		result, err := replay.Decode(data)
		if err != nil {
			return failure(stderr, fmt.Errorf("%s: %w", path, err))
		}
		results = append(results, result)
	}
	if err := replay.Comparable(results...); err != nil {
		return failure(stderr, err)
	}
	return write(stdout, stderr, replay.Table(results...))
}

func replayCapture(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var request replay.CaptureRequest
	var expect, caughtBy, at, policyFile, tokenFile, address string
	flags := newFlags(replayCommand + " " + captureAction)
	flags.StringVar(&request.Repository, "repository", "", "")
	flags.IntVar(&request.Number, "number", 0, "")
	flags.StringVar(&request.Commit, "commit", "", "")
	flags.StringVar(&at, "at", "", "")
	flags.StringVar(&expect, "expect", "", "")
	flags.StringVar(&caughtBy, "caught-by", "", "")
	flags.Func("reason", "", func(code string) error {
		request.Expect.Reasons = append(request.Expect.Reasons, policy.Code(code))
		return nil
	})
	flags.Func("objection", "", func(text string) error {
		objection, err := replay.ParseObjection(text)
		request.Expect.Objections = append(request.Expect.Objections, objection)
		return err
	})
	flags.Func("private-module", "", func(pattern string) error {
		request.PrivateModules = append(request.PrivateModules, pattern)
		return gomodule.ValidatePattern(pattern)
	})
	flags.StringVar(&request.Expect.Why, "why", "", "")
	flags.StringVar(&request.Scans, "scans", "", "")
	flags.StringVar(&request.Output, "output", "", "")
	flags.StringVar(&policyFile, "policy", "", "")
	flags.StringVar(&tokenFile, "token-file", "", "")
	flags.StringVar(&address, "api-url", publicGitHub, "")
	if err := flags.Parse(args); err != nil {
		return usageError(stderr, fmt.Sprintf("%s %s: %v", replayCommand, captureAction, err))
	}
	request.Expect.Outcome, request.Expect.CaughtBy = policy.Outcome(expect), replay.Part(caughtBy)
	if flags.NArg() > 0 || !request.Complete() {
		return usageError(stderr, captureNeeds)
	}
	if at != "" {
		moment, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return usageError(stderr, "--at needs a time such as 2026-01-02T03:04:05Z")
		}
		request.At = moment
	}
	if policyFile == "" {
		policyFile = filepath.Join(filepath.Dir(request.Output), replay.PolicyName)
	}
	rules, err := readPolicy(policyFile)
	if err != nil {
		return failure(stderr, err)
	}
	request.Policy = rules
	credentials, err := readerCredentials(tokenFile)
	if err != nil {
		return failure(stderr, err)
	}
	client, err := github.New(github.Options{APIURL: address, Credentials: credentials, HTTPClient: &http.Client{Timeout: captureTimeout, Transport: privatehttp.NewTransport()}})
	if err != nil {
		return failure(stderr, err)
	}
	recorded, err := replay.Capture(ctx, replay.Origin{GitHub: client, HTTP: guardedhttp.NewClient(), DockerHub: upstream.DockerHub, ChecksumKeys: gomodule.PublicKeys(), Now: time.Now}, request)
	if err != nil {
		return failure(stderr, err)
	}
	return write(stdout, stderr, describeCapture(request.Output, recorded))
}

func describeCapture(output string, recorded *replay.Case) string {
	var text strings.Builder
	_, _ = fmt.Fprintf(&text, "recorded %s#%d at %s as it was at %s in %s\n", recorded.PullRequest.Repository, recorded.PullRequest.Number,
		recorded.PullRequest.Head.SHA, recorded.AsOf.Format(time.RFC3339), output)
	for _, gap := range recorded.Gaps {
		_, _ = fmt.Fprintf(&text, "gap: %s\n", gap)
	}
	text.WriteString("the case holds a copy of the repository: keep it as private as the repository is\n")
	return text.String()
}

type environmentToken string

func (t environmentToken) Token(context.Context, string) (string, error) {
	return string(t), nil
}

func readerCredentials(path string) (github.Credentials, error) {
	if path != "" {
		return github.TokenFile(path), nil
	}
	for _, name := range tokenVariables {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			return environmentToken(value), nil
		}
	}
	return nil, fmt.Errorf("%w: use --token-file or set %s", github.ErrCredentials, strings.Join(tokenVariables, " or "))
}
