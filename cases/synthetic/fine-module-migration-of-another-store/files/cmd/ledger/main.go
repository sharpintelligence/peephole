package main

import (
	"fmt"
	"os"

	"github.com/acme-example/quill"
)

func main() {
	entries, err := quill.Open("postgres", os.Getenv("LEDGER_ENTRIES"))
	if err == nil {
		err = entries.Write(os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
