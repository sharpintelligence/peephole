// Command peephole reviews dependency update pull requests and decides which are safe to merge.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/sharpintelligence/peephole/internal/buildinfo"
	"github.com/sharpintelligence/peephole/internal/cli"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, buildinfo.Read())
}
