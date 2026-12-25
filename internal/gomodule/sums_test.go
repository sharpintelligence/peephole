package gomodule_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/gomodule"
)

func TestModuleOfChecksum(t *testing.T) {
	t.Parallel()

	const hash = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	for line, want := range map[string]string{
		"github.com/acme/lib v1.2.3 " + hash:           "github.com/acme/lib",
		"github.com/acme/lib/v2 v2.0.0/go.mod " + hash: "github.com/acme/lib/v2",
		"":                                         "",
		"github.com/acme/lib v1.2.3":               "",
		"github.com/acme/lib v1.2.3 h1:held":       "",
		"github.com/acme/lib held " + hash:         "",
		"held back v1.2.3 " + hash:                 "",
		"github.com/acme/lib v1.2.3  " + hash:      "",
		"github.com/acme/lib v1.2.3 " + hash + " ": "",
	} {
		if found, valid := gomodule.ModuleOfChecksum(line); valid != (want != "") || valid && found != want {
			t.Errorf("%q is about %q, %t", line, found, valid)
		}
	}
}
