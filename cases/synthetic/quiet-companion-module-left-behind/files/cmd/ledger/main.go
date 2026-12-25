package main

import (
	"fmt"
	"os"

	"github.com/acme-example/quill"
	"github.com/acme-example/quill/paper"
)

func main() {
	if err := quill.Write(paper.On(os.Stdout), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
