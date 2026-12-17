package runner

import (
	"context"

	"github.com/sharpintelligence/peephole/internal/review"
)

// Deliver is deliver for tests.
func (r *Runner) Deliver(ctx context.Context, assignment review.Assignment, document []byte) error {
	return r.deliver(ctx, r.options.Logger, assignment, document)
}
