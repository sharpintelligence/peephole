// Package server offers health and metrics over HTTP.
package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

const (
	readHeaderTimeout = 5 * time.Second
	idleTimeout       = time.Minute
	shutdownTimeout   = 10 * time.Second
	readyTimeout      = 5 * time.Second
	maxHeaderBytes    = 16 << 10
)

// Handler serves /healthz, which only says that the process runs, /readyz,
// which also needs ready to succeed, and /metrics.
func Handler(ready func(context.Context) error, metrics http.Handler) http.Handler {
	routes := http.NewServeMux()
	routes.HandleFunc("GET /healthz", func(writer http.ResponseWriter, _ *http.Request) {
		answer(writer, http.StatusOK, "ok\n")
	})
	routes.HandleFunc("GET /readyz", func(writer http.ResponseWriter, request *http.Request) {
		ctx, cancel := context.WithTimeout(request.Context(), readyTimeout)
		defer cancel()
		if err := ready(ctx); err != nil {
			answer(writer, http.StatusServiceUnavailable, "not ready\n")
			return
		}
		answer(writer, http.StatusOK, "ready\n")
	})
	routes.Handle("GET /metrics", metrics)
	return routes
}

func answer(writer http.ResponseWriter, status int, text string) {
	writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte(text))
}

// Serve answers on listener until ctx ends, then lets running requests finish.
func Serve(ctx context.Context, listener net.Listener, handler http.Handler) error {
	server := &http.Server{Handler: handler, ReadHeaderTimeout: readHeaderTimeout, IdleTimeout: idleTimeout, MaxHeaderBytes: maxHeaderBytes}
	finished := make(chan error, 1)
	go func() { finished <- server.Serve(listener) }()
	select {
	case err := <-finished:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		err := server.Shutdown(shutdown)
		if served := <-finished; !errors.Is(served, http.ErrServerClosed) {
			err = errors.Join(err, served)
		}
		return err
	}
}
