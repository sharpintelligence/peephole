package strictyaml_test

import (
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/strictyaml"
)

type document struct {
	Wait strictyaml.Duration `yaml:"wait"`
}

func TestDecode(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]time.Duration{"wait: 7d": 168 * time.Hour, "wait: 36h": 36 * time.Hour, "wait: 0s": 0} {
		var got document
		if err := strictyaml.Decode([]byte(text), &got); err != nil || time.Duration(got.Wait) != want {
			t.Errorf("%s: got %v, %v, want %v", text, time.Duration(got.Wait), err, want)
		}
	}
}

func TestDecodeRefuses(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ text, want string }{
		"empty":           {"", "empty"},
		"unknown field":   {"wait: 1h\nother: 1", "other"},
		"two documents":   {"wait: 1h\n---\nwait: 2h", "only one"},
		"trailing syntax": {"wait: 1h\n---\n{", "only one"},
		"too large":       {"wait: 1h #" + strings.Repeat("x", 1<<20), "larger"},
		"bad days":        {"wait: 1.5d", "invalid duration"},
		"bad duration":    {"wait: soon", "invalid duration"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var got document
			if err := strictyaml.Decode([]byte(test.text), &got); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want one about %q", err, test.want)
			}
		})
	}
}
