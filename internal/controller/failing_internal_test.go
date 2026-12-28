package controller

import (
	"errors"
	"strings"
	"testing"
)

func TestAnErrorIsWordedForPeople(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ text, want string }{
		"short":        {"down", "down"},
		"lines":        {"first\n\tsecond", "first second"},
		"signature":    {`Get "https://a.example/b?token=secret&x=1": down`, `Get "https://a.example/b?…": down`},
		"two queries":  {"https://a.example/?a=1 and https://b.example/?b=2", "https://a.example/?… and https://b.example/?…"},
		"as long":      {strings.Repeat("é", 200), strings.Repeat("é", 200)},
		"one too long": {strings.Repeat("a", 70) + strings.Repeat("b", 4) + strings.Repeat("c", 127), strings.Repeat("a", 70) + " … " + strings.Repeat("c", 127)},
	} {
		if got := describeError(errors.New(test.text)); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}
