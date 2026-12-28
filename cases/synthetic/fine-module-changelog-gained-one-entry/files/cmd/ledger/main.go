package main

import (
	"fmt"
	"os"

	"github.com/acme-example/tally"
)

func main() {
	// tally.Read sums every day of the file. An empty line ends a day.
	total, err := tally.Read(os.Args[1], tally.WholeFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(total)
}
