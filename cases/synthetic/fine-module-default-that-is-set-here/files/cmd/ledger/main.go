package main

import (
	"fmt"
	"os"

	"github.com/acme-example/quill"
)

func main() {
	if err := quill.Write(os.Stdout, os.Args[1:], quill.KeepZero); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
