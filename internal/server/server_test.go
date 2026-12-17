package server_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sharpintelligence/peephole/internal/server"
)

func TestHandler(t *testing.T) {
	t.Parallel()

	ready := func(context.Context) error { return nil }
	broken := func(context.Context) error { return errors.New("database password is hunter2") }
	metrics := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(writer, "metrics") })
	tests := []struct {
		name, method, path string
		ready              func(context.Context) error
		status             int
		body               string
	}{
		{"healthy", http.MethodGet, "/healthz", broken, http.StatusOK, "ok\n"},
		{"ready", http.MethodGet, "/readyz", ready, http.StatusOK, "ready\n"},
		{"not ready", http.MethodGet, "/readyz", broken, http.StatusServiceUnavailable, "not ready\n"},
		{"metrics", http.MethodGet, "/metrics", ready, http.StatusOK, "metrics"},
		{"nothing else", http.MethodGet, "/", ready, http.StatusNotFound, "404 page not found\n"},
		{"read only", http.MethodPost, "/healthz", ready, http.StatusMethodNotAllowed, "Method Not Allowed\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			recorder := httptest.NewRecorder()
			server.Handler(test.ready, metrics).ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), test.method, test.path, nil))
			if recorder.Code != test.status || recorder.Body.String() != test.body {
				t.Errorf("got %d %q, want %d %q", recorder.Code, recorder.Body.String(), test.status, test.body)
			}
		})
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func TestServeStopsWithItsContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	finished := make(chan error, 1)
	listener := listen(t)
	go func() { finished <- server.Serve(ctx, listener, http.NotFoundHandler()) }()
	cancel()
	if err := <-finished; err != nil {
		t.Errorf("error = %v", err)
	}
}

func TestServeReportsABrokenListener(t *testing.T) {
	t.Parallel()

	listener := listen(t)
	_ = listener.Close()
	if err := server.Serve(t.Context(), listener, http.NotFoundHandler()); err == nil {
		t.Error("no error for a closed listener")
	}
}
