package renderworker

import (
	"context"

	"github.com/sharpintelligence/peephole/internal/render"
)

// CompareAndTell is Compare, and also returns the error of each version, with
// what the program wrote, that the response leaves out.
func (w *Worker) CompareAndTell(ctx context.Context, request render.Request) (render.Response, map[string]error, error) {
	return w.compare(ctx, request)
}
