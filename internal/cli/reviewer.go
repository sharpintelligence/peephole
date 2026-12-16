package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/runner"
)

const (
	reviewerCommand   = "run-reviewer"
	defaultTimeout    = 30 * time.Minute
	defaultInterval   = time.Minute
	minimumTokenBytes = 16
)

func runReviewer(ctx context.Context, args []string, stderr io.Writer) int {
	flags := newFlags(reviewerCommand)
	address := flags.String("url", "", "")
	tokenFile := flags.String("token-file", "", "")
	timeout := flags.Duration("timeout", defaultTimeout, "")
	interval := flags.Duration("interval", defaultInterval, "")
	once := flags.Bool("once", false, "")
	var passed []string
	flags.Func("pass-env", "", func(name string) error {
		passed = append(passed, name)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return usageError(stderr, fmt.Sprintf("%s: %v", reviewerCommand, err))
	}
	if *address == "" || *tokenFile == "" || *timeout <= 0 || *interval <= 0 || flags.NArg() == 0 {
		return usageError(stderr, reviewerCommand+" needs --url <address> --token-file <file> -- <command>")
	}
	token, err := os.ReadFile(filepath.Clean(*tokenFile))
	if err != nil {
		return failure(stderr, fmt.Errorf("read runner token: %w", err))
	}
	secret := strings.TrimSpace(string(token))
	if len(secret) < minimumTokenBytes {
		return failure(stderr, errors.New("the token file holds no runner token"))
	}
	client, err := runner.NewClient(*address, secret)
	if err != nil {
		return failure(stderr, err)
	}
	reviewer, err := runner.New(runner.Options{
		Client: client, Command: flags.Args(), PassEnv: passed, Timeout: *timeout, Interval: *interval,
		Output: stderr, Logger: slog.New(slog.NewJSONHandler(stderr, nil)),
	})
	if err != nil {
		return failure(stderr, err)
	}
	work := reviewer.Run
	if *once {
		work = reviewer.Once
	}
	err = work(ctx)
	if errors.Is(err, runner.ErrNothingToReview) {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", programName, err)
		return ExitSuccess
	}
	if err != nil {
		return failure(stderr, err)
	}
	return ExitSuccess
}
