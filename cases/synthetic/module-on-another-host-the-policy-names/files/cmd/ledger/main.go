package main

import (
	"fmt"
	"os"

	"go.example.org/ink"
)

func main() {
	for _, name := range os.Args[1:] {
		if err := ink.Print(os.Stdout, name); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
