package packageversion_test

import (
	"fmt"
	"testing"

	"github.com/sharpintelligence/peephole/internal/packageversion"
)

func Example() {
	order, known := packageversion.Compare(packageversion.Debian, "1.0~rc1-1", "1.0-1")
	fmt.Println(order, known)
	_, known = packageversion.Compare("rpm", "1.0-1", "1.0-2")
	fmt.Println(known)
	// Output:
	// -1 true
	// false
}

func TestOrder(t *testing.T) {
	t.Parallel()

	for kind, ascending := range map[string][][]string{
		packageversion.Debian: {
			{"2.35-0ubuntu3.15", "2.35-0ubuntu3.18"},
			{"1:1.3.dfsg+really1.3.1-1+b1", "1:1.3.dfsg+really1.3.1-1+deb13u1"},
			{"1.5.5+dfsg2-2build1.1", "1.5.5+dfsg2-2ubuntu0.1"},
			{"3.5.7-1~deb13u3", "3.5.9-1~deb13u1", "3.5.9-1", "1:0.1-1"},
			{"2.4.14", "2.4.15ubuntu0.1"},
			{"1.0~~", "1.0~~a", "1.0~", "1.0", "1.0a", "1.0+", "1.0.1"},
			{"1.0-1", "1.0-1-1", "1.0-1.1-1"},
			{"9", "10", "99999999999999999999998", "99999999999999999999999"},
			{"1.2-a", "1.2-a1", "1.2-b"},
		},
		packageversion.Alpine: {
			{"3.5.8-r0", "3.5.9-r0", "3.5.10-r0"},
			{"1.2.5-r9", "1.2.5-r12", "1.2.5-r13", "1.2.5.1-r0"},
			{"1.0_alpha", "1.0_alpha2", "1.0_beta", "1.0_pre1", "1.0_rc1", "1.0_rc2", "1.0-r0", "1.0_git20240101", "1.0_p1", "1.0_p1-r1", "1.0a", "1.0b", "1.0.1"},
			{"20260909-r0", "20261020-r0"},
			{"1.01", "1.1", "1.10"},
			{"1.010", "1.02"},
			{"1.0_rc1", "1.0_rc1_p1", "1.0"},
		},
	} {
		for _, versions := range ascending {
			for first := range versions {
				for second := range versions {
					want := min(1, max(-1, first-second))
					if got, known := packageversion.Compare(kind, versions[first], versions[second]); !known || got != want {
						t.Errorf("%s: %s to %s = %d, %t, want %d", kind, versions[first], versions[second], got, known, want)
					}
				}
			}
		}
	}
}

func TestEqualInOtherWords(t *testing.T) {
	t.Parallel()

	for _, pair := range [][2]string{{"0:1.0-1", "1.0-1"}, {"1.0", "1.0-0"}, {"1.01-1", "1.1-1"}} {
		if got, known := packageversion.Compare(packageversion.Debian, pair[0], pair[1]); !known || got != 0 {
			t.Errorf("%v = %d, %t", pair, got, known)
		}
	}
}

func TestUnknownOrder(t *testing.T) {
	t.Parallel()

	for _, test := range [][3]string{
		{"rpm", "1-1", "2-1"},
		{"", "1", "1"},
		{packageversion.Debian, "", "1.0"},
		{packageversion.Debian, "1.0", "a:1.0"},
		{packageversion.Debian, "1.0", "UNKNOWN"},
		{packageversion.Debian, "1.0", "1.0 2"},
		{packageversion.Debian, "1.0", "1.0-"},
		{packageversion.Debian, "1.0", ":1.0"},
		{packageversion.Alpine, "1.0-r0", "1.0-1"},
		{packageversion.Alpine, "", "1.0-r0"},
		{packageversion.Alpine, "1.0_other1", "1.0"},
		{packageversion.Alpine, "1.0~abcdef0-r0", "1.0~1234567-r0"},
		{packageversion.Alpine, "1.0~abcdef0-r0", "1.0-r0"},
	} {
		if _, known := packageversion.Compare(test[0], test[1], test[2]); known {
			t.Errorf("%v has an order", test)
		}
	}
}
