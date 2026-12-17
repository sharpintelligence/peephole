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

	"github.com/sharpintelligence/peephole/internal/safetext"
)

// ErrPanic is what work returns that panicked.
var ErrPanic = errors.New("an error inside peephole stopped this")

const (
	causeLimit = 300
	taskKey    = "task"
)

// Call runs work. A panic in it is logged with its stack and becomes
// ErrPanic. One in another goroutine that work started is not caught: see Group.
func Call(ctx context.Context, logger *slog.Logger, task string, work func() error) error {
	return NewJournal(logger).Call(ctx, task, work)
}

// Journal logs panics of tasks that are repeated. If a task fails again with
// the cause it had the last time, only that is logged.
type Journal struct {
	logger *slog.Logger
	mutex  sync.Mutex
	causes map[string]string
}

// NewJournal returns an empty Journal.
func NewJournal(logger *slog.Logger) *Journal {
	return &Journal{logger: logger, causes: map[string]string{}}
}

// Call is like the function Call.
func (j *Journal) Call(ctx context.Context, task string, work func() error) (err error) {
	defer func() {
		if cause := recover(); cause != nil {
			j.log(ctx, task, cause)
			err = fmt.Errorf("%s: %w", task, ErrPanic)
		}
	}()
	return work()
}

func (j *Journal) log(ctx context.Context, task string, cause any) {
	stack := debug.Stack()
	if elsewhere, isElsewhere := cause.(collected); isElsewhere {
		cause, stack = elsewhere.cause, elsewhere.stack
	}
	text := safetext.Line(fmt.Sprint(cause), causeLimit)
	j.mutex.Lock()
	defer j.mutex.Unlock()
	if last, failed := j.causes[task]; failed && last == text {
		j.logger.ErrorContext(ctx, "panic again", taskKey, task)
		return
	}
	j.causes[task] = text
	j.logger.ErrorContext(ctx, "panic", taskKey, task, "cause", text, "stack", string(stack))
}

// Handler answers with 500 if next panics. If next has begun to answer, the
// connection is closed instead, so that half an answer does not look whole.
func Handler(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		answer := &answer{ResponseWriter: writer}
		err := Call(request.Context(), logger, request.Method+" "+request.URL.Path, func() error {
			defer func() {
				cause := recover()
				failure, _ := cause.(error)
				if answer.aborted = errors.Is(failure, http.ErrAbortHandler); cause != nil && !answer.aborted {
					panic(cause)
				}
			}()
			next.ServeHTTP(answer, request)
			return nil
		})
		if answer.aborted || err != nil && answer.begun {
			panic(http.ErrAbortHandler)
		}
		if err != nil {
			http.Error(writer, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		}
	})
}

type answer struct {
	http.ResponseWriter
	begun, aborted bool
}

func (a *answer) WriteHeader(status int) {
	a.begun = true
	a.ResponseWriter.WriteHeader(status)
}

func (a *answer) Write(content []byte) (int, error) {
	a.begun = true
	return a.ResponseWriter.Write(content)
}

// Unwrap lets http.ResponseController set deadlines.
func (a *answer) Unwrap() http.ResponseWriter { return a.ResponseWriter }

// collected is a panic of another goroutine with the stack it had there.
type collected struct {
	cause any
	stack []byte
}

// Group runs functions at the same time. If one panics, Wait panics in the
// goroutine that waits, where Call can catch it.
type Group struct {
	waiting sync.WaitGroup
	mutex   sync.Mutex
	cause   *collected
}

// Go starts work.
func (g *Group) Go(work func()) {
	g.waiting.Go(func() {
		defer func() {
			if cause := recover(); cause != nil {
				g.mutex.Lock()
				defer g.mutex.Unlock()
				g.cause = &collected{cause, debug.Stack()}
			}
		}()
		work()
	})
}

// Wait returns when everything that was started has ended.
func (g *Group) Wait() {
	g.waiting.Wait()
	if g.cause != nil {
		panic(*g.cause)
	}
}
