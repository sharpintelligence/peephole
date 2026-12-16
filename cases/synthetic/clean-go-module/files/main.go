package main

import "github.com/acme-example/ledger"

func main() {
	ledger.Open("shop").Close()
}
