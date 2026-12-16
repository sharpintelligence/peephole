package version_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/version"
)

func TestSatisfies(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		constraint, candidate string
		caret, want           bool
	}{
		{"1.2.3", "1.2.3", false, true},
		{"1.2.3", "1.2.4", false, false},
		{"1.2.3", "1.2.3-rc.1", false, false},
		{"1.2", "1.2.9", false, true},
		{"4", "4.9.9", false, true},
		{"4.x", "4.9.9", false, true},
		{"4.x.x", "5.0.0", false, false},
		{"1.2.3", "1.9.0", true, true},
		{"1.2.3", "2.0.0", true, false},
		{"0.8", "0.8.4", true, true},
		{"0.8", "0.9.0", true, false},
		{"^1.2.3", "1.9.0", false, true},
		{"^1.2.3", "1.2.2", false, false},
		{"^0.2.3", "0.2.9", false, true},
		{"^0.2.3", "0.3.0", false, false},
		{"^0.0.3", "0.0.4", false, false},
		{"^0", "0.9.0", false, true},
		{"~1.2.3", "1.2.9", false, true},
		{"~1.2.3", "1.3.0", false, false},
		{"~1", "1.9.0", false, true},
		{"~=1.4.2", "1.4.9", false, true},
		{"~=1.4.2", "1.5.0", false, false},
		{">=1.2,<2", "1.9.0", false, true},
		{">=1.2, <2", "2.0.0", false, false},
		{">= 1.2 <2", "1.1.0", false, false},
		{">1.2.3", "1.2.3", false, false},
		{"<=1.2.3", "1.2.3", false, true},
		{"^1.0.0 || ^2.0.0", "2.3.0", false, true},
		{"^1.0.0 || ^2.0.0", "3.0.0", false, false},
		{"*", "9.9.9", false, true},
		{"*", "latest", false, false},
		{"", "1.0.0", false, false},
		{"latest", "1.0.0", false, false},
		{"npm:other@1.0.0", "1.0.0", false, false},
		{"1.2.3.4.5", "1.2.3", false, false},
	} {
		if got := version.Satisfies(test.constraint, test.candidate, test.caret); got != test.want {
			t.Errorf("%q by %q (caret %t): got %t", test.constraint, test.candidate, test.caret, got)
		}
	}
}

func TestWorse(t *testing.T) {
	t.Parallel()

	order := []version.Kind{version.Digest, version.Added, version.Patch, version.Minor, version.Major, version.Unknown}
	for low := range order {
		for high := low; high < len(order); high++ {
			if version.Worse(order[low], order[high]) != order[high] || version.Worse(order[high], order[low]) != order[high] {
				t.Errorf("%s should be worse than %s", order[high], order[low])
			}
		}
	}
}
