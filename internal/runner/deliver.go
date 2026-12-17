package runner

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	defaultFirstPause    = time.Second
	defaultAnswerTimeout = 45 * time.Second
	longestPause         = time.Minute
)

// temporaryError is a failure after which the same request can succeed.
// Peephole asks for a pause with after, or leaves it at zero.
type temporaryError struct {
	cause error
	after time.Duration
}

func (e *temporaryError) Error() string { return e.cause.Error() }

func (e *temporaryError) Unwrap() error { return e.cause }

// deliver sends a verdict until peephole has recorded it, refuses it for good
// or the claim ends, because a hold that is not delivered does not count. A
// token is good for one verdict, so a repeated delivery records nothing twice:
// if the token turns out to be used, an earlier try arrived and only its answer
// was lost.
func (r *Runner) deliver(ctx context.Context, logger *slog.Logger, assignment review.Assignment, document []byte) error {
	pause := r.options.FirstPause
	for repeated := false; ; repeated = true {
		receipt, err := r.deliverOnce(ctx, assignment, document)
		if err == nil {
			logger.InfoContext(ctx, "verdict recorded", "recommendation", receipt.Recommendation, "risk", receipt.Risk, "unchecked", receipt.Unchecked, "parts_left", receipt.PartsLeft)
			return nil
		}
		if repeated && refusedWith(err, review.TokenUsed) {
			logger.InfoContext(ctx, "verdict recorded by an earlier try")
			return nil
		}
		var temporary *temporaryError
		left := time.Until(assignment.ExpiresAt)
		if !errors.As(err, &temporary) || left < r.options.FirstPause {
			return err
		}
		wait := min(max(pause, temporary.after), longestPause, left/2)
		logger.WarnContext(ctx, "verdict not delivered, trying again", "error", err, "wait", wait.String())
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
		pause = min(2*pause, longestPause)
	}
}

func (r *Runner) deliverOnce(ctx context.Context, assignment review.Assignment, document []byte) (review.Receipt, error) {
	ctx, cancel := context.WithTimeout(ctx, r.options.AnswerTimeout)
	defer cancel()
	return r.options.Client.Submit(ctx, assignment, document)
}
