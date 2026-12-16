// Command peephole reviews dependency update pull requests and decides which are safe to merge.
package main

import (
	"os"

	"github.com/sharpintelligence/peephole/internal/buildinfo"
	"github.com/sharpintelligence/peephole/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, buildinfo.Read()))
}
