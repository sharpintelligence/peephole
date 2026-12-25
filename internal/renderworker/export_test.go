package renderworker

import (
	"context"

	"github.com/sharpintelligence/peephole/internal/render"
	"github.com/sharpintelligence/peephole/internal/sandbox"
)

// AsideSuffix ends the name of a file while kustomize runs without it.
const AsideSuffix = asideSuffix

// CompareAndTell is Compare, and also returns the error of each version, with
// what the program wrote, that the response leaves out.
func (w *Worker) CompareAndTell(ctx context.Context, request render.Request) (render.Response, map[string]error, error) {
	return w.compare(ctx, request)
}

// RunWith makes the worker start every program but those of Check with run.
func (w *Worker) RunWith(run func(context.Context, sandbox.Program, sandbox.Limits) ([]byte, error)) {
	w.run = run
}
