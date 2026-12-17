// Package guard turns a panic into an error, so that one broken input does
// not end the whole process.
package guard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"sync"
)

// ErrPanic is what work returns that panicked.
var ErrPanic = errors.New("an error inside peephole stopped this")

// Call runs work. A panic in it is logged with its stack and becomes
// ErrPanic. One in another goroutine that work started is not caught: see Group.
func Call(ctx context.Context, logger *slog.Logger, task string, work func() error) (err error) {
	defer func() {
		if cause := recover(); cause != nil {
			logger.ErrorContext(ctx, "panic", "task", task, "cause", fmt.Sprint(cause), "stack", string(debug.Stack()))
			err = fmt.Errorf("%s: %w", task, ErrPanic)
		}
	}()
	return work()
}

// Handler answers with 500 if next panics, unless it has answered already.
func Handler(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		err := Call(request.Context(), logger, request.Method+" "+request.URL.Path, func() error {
			next.ServeHTTP(writer, request)
			return nil
		})
		if err != nil {
			http.Error(writer, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		}
	})
}

// Group runs functions at the same time. If one panics, Wait panics in the
// goroutine that waits, where Call can catch it.
type Group struct {
	waiting sync.WaitGroup
	mutex   sync.Mutex
	cause   string
}

// Go starts work.
func (g *Group) Go(work func()) {
	g.waiting.Go(func() {
		defer func() {
			if cause := recover(); cause != nil {
				g.mutex.Lock()
				defer g.mutex.Unlock()
				g.cause = fmt.Sprintf("%v\n%s", cause, debug.Stack())
			}
		}()
		work()
	})
}

// Wait returns when everything that was started has ended.
func (g *Group) Wait() {
	g.waiting.Wait()
	if g.cause != "" {
		panic(g.cause)
	}
}
