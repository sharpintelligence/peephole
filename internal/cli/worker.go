package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"

	"github.com/sharpintelligence/peephole/internal/renderworker"
	"github.com/sharpintelligence/peephole/internal/server"
)

const (
	defaultWorkerAddress = ":8081"
	helmVariable         = "PEEPHOLE_HELM"
	kustomizeVariable    = "PEEPHOLE_KUSTOMIZE"
	defaultHelm          = "/usr/local/bin/helm"
	defaultKustomize     = "/usr/local/bin/kustomize"
)

func runRenderWorker(ctx context.Context, args []string, stderr io.Writer) int {
	address := defaultWorkerAddress
	if len(args) > 1 {
		return usageError(stderr, fmt.Sprintf("%s takes at most one argument, got %s", workerCommand, quoteAll(args)))
	}
	if len(args) == 1 {
		address = args[0]
	}
	if err := serveRenderWorker(ctx, address, slog.New(slog.NewJSONHandler(stderr, nil))); err != nil {
		return failure(stderr, err)
	}
	return ExitSuccess
}

func serveRenderWorker(ctx context.Context, address string, logger *slog.Logger) error {
	worker := renderworker.New(fromEnvironment(helmVariable, defaultHelm), fromEnvironment(kustomizeVariable, defaultKustomize))
	tools, err := worker.Check(ctx)
	if err != nil {
		return err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		return err
	}
	logger.InfoContext(ctx, "rendering", "listen", listener.Addr().String(), "tools", tools)
	return server.Serve(ctx, listener, worker.Handler())
}

func fromEnvironment(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
