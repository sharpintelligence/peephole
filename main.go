// This command prints a greeting.
package main

import "fmt"

// Greeting returns a greeting for name, or for the world when name is empty.
func Greeting(name string) string {
	if name == "" {
		name = "world"
	}
	return fmt.Sprintf("Hello, %s!", name)
}

func main() {
	fmt.Println(Greeting(""))
}
