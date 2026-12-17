package runner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/review"
)

// Environment variables the command receives.
const (
	EnvBundle  = "PEEPHOLE_BUNDLE_DIR"
	EnvVerdict = "PEEPHOLE_VERDICT_FILE"
	EnvHead    = "PEEPHOLE_HEAD_SHA"
)

const (
	submitReserve    = time.Minute
	terminationDelay = 5 * time.Second
	verdictName      = "verdict.json"
	bundleName       = "bundle.json"
	schemaName       = "verdict.schema.json"
	questionsName    = "questions"
	bundleDirectory  = "bundle"
	resultDirectory  = "result"
	privateDirectory = 0o700
	privateFile      = 0o600
)

var (
	// ErrNothingToReview means no review could be claimed.
	ErrNothingToReview = errors.New("no update waits for a review")
	// ErrTokenInEnvironment means a variable meant for the command holds the runner token.
	ErrTokenInEnvironment = errors.New("a variable passed to the command holds the runner token")

	errNoCommand = errors.New("a command is required")
	// ErrNoVerdict means the command left no usable verdict file.
	ErrNoVerdict = errors.New("the command wrote no usable verdict file")

	passedByDefault = []string{"PATH", "HOME", "USER", "SHELL", "LANG", "LC_ALL", "TZ", "TMPDIR"}
)

// Options configure a Runner. Client may be nil if only Review is used. PassEnv names variables the command gets on top
// of a short list of harmless ones; nothing else of the environment reaches it.
// FirstPause comes before a verdict is delivered again, and AnswerTimeout is
// how long one delivery may take. Both have a default.
type Options struct {
	Client   *Client
	Command  []string
	PassEnv  []string
	Timeout  time.Duration
	Interval time.Duration
	Output   io.Writer
	Logger   *slog.Logger

	FirstPause    time.Duration
	AnswerTimeout time.Duration
}

// Runner reviews one update at a time.
type Runner struct {
	options     Options
	program     string
	environment []string
}

// New returns a Runner. A relative command is looked up from the current
// directory now, because it later starts in the directory of the bundle.
func New(options Options) (*Runner, error) {
	if len(options.Command) == 0 {
		return nil, errNoCommand
	}
	program, err := exec.LookPath(options.Command[0])
	if err != nil {
		return nil, fmt.Errorf("find the command: %w", err)
	}
	if program, err = filepath.Abs(program); err != nil {
		return nil, fmt.Errorf("find the command: %w", err)
	}
	options.FirstPause = cmp.Or(options.FirstPause, defaultFirstPause)
	options.AnswerTimeout = cmp.Or(options.AnswerTimeout, defaultAnswerTimeout)
	runner := &Runner{options: options, program: program}
	for _, name := range append(slices.Clone(passedByDefault), options.PassEnv...) {
		value, set := os.LookupEnv(name)
		if !set {
			continue
		}
		if options.Client != nil && strings.Contains(value, options.Client.token) {
			return nil, fmt.Errorf("%w: %s", ErrTokenInEnvironment, name)
		}
		runner.environment = append(runner.environment, name+"="+value)
	}
	return runner, nil
}

// Run reviews updates until ctx ends or the runner's token is refused.
func (r *Runner) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		err := r.Once(ctx)
		if refusedWith(err, review.Unauthorized) || refusedWith(err, review.TooManyFailures) {
			return err
		}
		if err == nil {
			continue
		}
		if !errors.Is(err, ErrNothingToReview) && ctx.Err() == nil {
			r.options.Logger.ErrorContext(ctx, "review failed", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(r.options.Interval):
		}
	}
	return nil
}

// Once claims the oldest review it can get, runs the command and submits its
// verdict. A claim that comes to nothing expires by itself.
func (r *Runner) Once(ctx context.Context) error {
	offers, err := r.options.Client.Offers(ctx)
	if err != nil {
		return fmt.Errorf("list reviews: %w", err)
	}
	for _, offer := range offers {
		assignment, err := r.options.Client.Claim(ctx, offer.ID)
		if refusedWith(err, review.ReviewTaken) {
			continue
		}
		if err != nil {
			return fmt.Errorf("claim review %d: %w", offer.ID, err)
		}
		return r.review(ctx, assignment)
	}
	return ErrNothingToReview
}

func refusedWith(err error, code review.RefusalCode) bool {
	var refusal *review.Refusal
	return errors.As(err, &refusal) && refusal.Code == code
}

func (r *Runner) review(ctx context.Context, assignment review.Assignment) error {
	logger := r.options.Logger.With("review", assignment.ReviewID, "repository", assignment.Subject.Repository, "number", assignment.Subject.Number, "head", assignment.Subject.HeadSHA)
	logger.InfoContext(ctx, "reviewing", "expires_at", assignment.ExpiresAt)
	document, err := r.Review(ctx, assignment)
	if err != nil {
		return fmt.Errorf("review %d: %w", assignment.ReviewID, err)
	}
	if err := r.deliver(ctx, logger, assignment, document); err != nil {
		return fmt.Errorf("submit verdict for review %d: %w", assignment.ReviewID, err)
	}
	return nil
}

// Review runs the command on an assignment and returns the verdict document it
// wrote, without sending it anywhere.
func (r *Runner) Review(ctx context.Context, assignment review.Assignment) ([]byte, error) {
	workspace, err := os.MkdirTemp("", "peephole-review-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(workspace) }()
	if err := writeBundle(workspace, assignment.Bundle); err != nil {
		return nil, err
	}
	result, err := os.OpenRoot(filepath.Join(workspace, resultDirectory))
	if err != nil {
		return nil, err
	}
	defer func() { _ = result.Close() }()
	if err := r.execute(ctx, workspace, assignment); err != nil {
		return nil, err
	}
	return readVerdict(result)
}

func (r *Runner) execute(ctx context.Context, workspace string, assignment review.Assignment) error {
	deadline := time.Now().Add(r.options.Timeout)
	if latest := assignment.ExpiresAt.Add(-submitReserve); latest.Before(deadline) {
		deadline = latest
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	command := exec.CommandContext(ctx, r.program, r.options.Command[1:]...) //nolint:gosec // the operator chooses the command
	command.Dir = filepath.Join(workspace, bundleDirectory)
	command.Env = append(slices.Clone(r.environment),
		EnvBundle+"="+command.Dir,
		EnvVerdict+"="+filepath.Join(workspace, resultDirectory, verdictName),
		EnvHead+"="+assignment.Subject.HeadSHA)
	command.Stdout, command.Stderr = r.options.Output, r.options.Output
	command.WaitDelay = terminationDelay
	defer killWholeGroup(command)()
	err := command.Run()
	if ctx.Err() != nil {
		return fmt.Errorf("the command was stopped: %w", ctx.Err())
	}
	if err != nil {
		return fmt.Errorf("the command failed: %w", err)
	}
	return nil
}
