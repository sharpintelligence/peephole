package main

import (
	"fmt"
	"testing"
)

func TestGreeting(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "named", in: "Gopher", want: "Hello, Gopher!"},
		{name: "empty", in: "", want: "Hello, world!"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Greeting(tt.in); got != tt.want {
				t.Errorf("Greeting(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func ExampleGreeting() {
	fmt.Println(Greeting("Gopher"))
	// Output: Hello, Gopher!
}

func Example_main() {
	main()
	// Output: Hello, world!
}
