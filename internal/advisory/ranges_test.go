package advisory

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/version"
)

func TestAffects(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		text, version   string
		affected, known bool
	}{
		{"< 1.2.3", "1.2.2", true, true},
		{"< 1.2.3", "v1.2.3", false, true},
		{"<= v1.2.3", "1.2.3", true, true},
		{">= 1.0, < 1.2", "1.1.9", true, true},
		{">= 1.0 && < 1.2", "0.9", false, true},
		{">1.0 <1.2", "1.0", false, true},
		{"= 1.4", "1.4.0", true, true},
		{"1.4.0", "1.4.1", false, true},
		{"< 1.2 || >= 2.0, < 2.1", "2.0.5", true, true},
		{"< 1.2 || >= 2.0, < 2.1", "1.5", false, true},
		{"< 1.2, >= 2.0, < 2.1", "2.0.5", false, false},
		{"< 1.2, >= 2.0", "2.0.5", false, false},
		{"< 1.2.3", "1.2.3-rc.1", false, false},
		{"< v1.2.3+k3s2", "v1.2.3+k3s1", false, false},
		{"<= v1.2.3+k3s2", "v1.2.3+k3s2", true, true},
		{"1.0, 1.1", "1.1", false, false},
		{"1.0 - 1.3", "1.1", false, false},
		{"^1.2", "1.3", false, false},
		{"all versions", "1.1", false, false},
		{"< next", "1.1", false, false},
		{"< 1.2-", "1.1", false, false},
		{"", "1.1", false, false},
		{"< 1.2 || somewhere", "1.1", false, false},
	} {
		t.Run(test.text+" with "+test.version, func(t *testing.T) {
			t.Parallel()

			candidate, valid := version.Parse(test.version)
			if !valid {
				t.Fatal("the version is invalid")
			}
			if affected, known := affects(test.text, candidate); affected != test.affected || known != test.known {
				t.Errorf("affected %t, known %t", affected, known)
			}
		})
	}
}
