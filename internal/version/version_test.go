package version_test

import (
	"fmt"
	"testing"

	"github.com/sharpintelligence/peephole/internal/version"
)

func TestClassify(t *testing.T) {
	t.Parallel()

	tests := []struct {
		from, to string
		want     version.Kind
	}{
		{"1.2.3", "1.2.4", version.Patch},
		{"1.2.3.4", "1.2.3.5", version.Patch},
		{"v1.2.3", "v1.3.0", version.Minor},
		{"1.2.3", "2.0.0", version.Major},
		{"v4", "v5", version.Major},
		{"0.3.1", "0.4.0", version.Major},
		{"0.3.1", "0.3.2", version.Patch},
		{"202612070947", "202612151107", version.Major},
		{"1.2.3", "1.3", version.Minor},
		{"2026.04", "2026.05", version.Minor},

		{"1.2.3", "1.2.3", version.Digest},
		{"latest", "latest", version.Digest},
		{"", "", version.Digest},

		{"1.2.4", "1.2.3", version.Unknown},
		{"1.3.0", "1.2.9", version.Unknown},
		{"2", "1.9", version.Unknown},
		{"v1.2.3", "1.2.3", version.Unknown},
		{"1.2", "1.2.1", version.Unknown},
		{"1.2.1", "1.2", version.Unknown},
		{"1.02", "1.2", version.Unknown},
		{"latest", "1.2.3", version.Unknown},
		{"", "1.2.3", version.Unknown},
		{"1.2.3", "", version.Unknown},
		{"1.2.3", "1.2.4/x", version.Unknown},
		{"9999999999999999999", "99999999999999999999", version.Unknown},

		{"18.1-alpine", "18.2-alpine", version.Minor},
		{"16.4-alpine3.18", "16.4-alpine3.20", version.Minor},
		{"16.4-alpine3.9", "16.4-alpine3.10", version.Minor},
		{"16.4-alpine3.20", "16.4-alpine3.18", version.Unknown},
		{"16.4-alpine3.20", "16.5-alpine3.18", version.Unknown},
		{"16.4-alpine3.20", "16.5-alpine3.20", version.Minor},
		{"18-alpine", "18-slim", version.Unknown},
		{"18.1", "18.2-alpine", version.Unknown},
		{"18.1-alpine", "18.2", version.Unknown},
		{"18.1-alpine", "18.2-alpine3", version.Unknown},
		{"1.3.0-rootless", "1.3.1", version.Unknown},

		{"1.2.3-r4", "1.2.3-r5", version.Minor},
		{"1.2.3-r9", "1.2.3-r10", version.Minor},
		{"1.2.3-r5", "1.2.3-r4", version.Unknown},
		{"1.2.3-r5", "1.2.4-r0", version.Patch},
		{"1.2.3-debian-12-r9", "1.2.4-debian-12-r0", version.Patch},
		{"1.2.3-debian-12-r9", "1.2.4-debian-11-r10", version.Unknown},
		{"v1.30.1-k3s1", "v1.30.1-k3s2", version.Minor},
		{"v1.30.1-k3s2", "v1.30.1-k3s1", version.Unknown},
		{"v1.30.1-k3s2", "v1.30.2-k3s1", version.Patch},
		{"v1.30.1+k3s1", "v1.30.1+k3s2", version.Unknown},
		{"1.2.3+build1", "1.2.4+build1", version.Unknown},
		{"1.0.post1", "1.0.post2", version.Minor},
		{"1.0.post2", "1.0.post1", version.Unknown},

		{"19.0.0-rc.1", "19.0.0-rc.2", version.Minor},
		{"19.0.0-rc.2", "19.0.0-rc.1", version.Unknown},
		{"19.0.0-rc2", "19.0.0", version.Minor},
		{"19.0.0-rc.2", "19.0.1-rc.1", version.Patch},
		{"19.0.0-rc2", "19.0.1-rc1", version.Patch},
		{"19.0.0", "19.0.0-rc.1", version.Unknown},
		{"19.0.0", "19.0.1-rc.1", version.Unknown},
		{"19.0.0-beta.2", "19.0.0-rc.1", version.Unknown},
		{"19.0.0-rc.1", "19.0.1", version.Patch},

		{"1.2.3-a1b2c3d", "1.2.4-a1b2c3e", version.Unknown},
		{"1.2.3-1234567", "1.2.3-1234568", version.Unknown},
		{"1.2.3-a1b2c3d4e5", "1.2.4-a1b2c3d4e5", version.Unknown},
		{"1.2.3-a1b2", "1.2.3-a1b3", version.Unknown},
		{"1.2.3-20260101", "1.2.3-20260201", version.Minor},
		{"1.2.3-a1b2c3d", "1.2.4", version.Unknown},
		{"1.2.3", "1.2.4-a1b2c3d", version.Unknown},
		{"1.2.3-ab12345678", "1.2.4-ab12345678", version.Unknown},
		{"1.2.3-12345678", "1.2.4-12345678", version.Patch},
		{"1.2.3-defaced", "1.2.4-defaced", version.Patch},
		{"18.1-alpine", "18.2-slim", version.Unknown},
		{"1.2-r1", "1.2.0-r2", version.Unknown},
		{"19.0.0-rc.2", "19.0.1-alpine", version.Unknown},
		{"1.2.3-debian-12-r5", "1.2.3-debian-11-r6", version.Unknown},
		{"1.2.3-r5-alpine3.20", "1.2.3-r6-alpine3.18", version.Unknown},
		{"1.2.3-r5-alpine3.18", "1.2.3-r6-alpine3.20", version.Minor},
		{"1.2.3-alpine3.18-r5", "1.2.3-alpine3.20-r0", version.Minor},
		{"1.2.3-r5-alpine3.18", "1.2.3-r4-alpine3.20", version.Unknown},
		{"1.2.3-dev-debian12", "1.2.4-dev-debian11", version.Unknown},
		{"1.2.3-dev-debian11", "1.2.4-dev-debian11", version.Patch},
		{"1.2.3-5-g1234567", "1.2.3-5-g9234567", version.Unknown},
		{"1.2.3-5-g1234567", "1.2.4-5-g9234567", version.Unknown},
		{"1.2.3-decade", "1.2.4-decade", version.Patch},
		{"1.2.3-x.", "1.2.4-x.", version.Patch},
		{"1.2.3-99999999999999999999", "1.2.4-99999999999999999999", version.Unknown},
		{"1.2.3-r99999999999999999999", "1.2.4-r99999999999999999999", version.Unknown},

		{"1.2.3-alpine3.22", "1.2.4-alpine3.23", version.Minor},
		{"1.2.3-alpine3.22", "1.2.4-alpine4.0", version.Unknown},
		{"1.2.3-alpine3.22", "1.2.4-alpine4.22", version.Minor},
		{"1.2.3-alpine3.22", "1.2.4-alpine3.22", version.Patch},
		{"1.2.3.4-alpine3.22", "1.2.3.5-alpine3.23", version.Minor},
		{"1.2.3-alpine3.22", "1.3.0-alpine3.23", version.Minor},
		{"1.2.3-alpine3.22", "2.0.0-alpine3.23", version.Major},
		{"0.2.3-alpine3.22", "0.3.0-alpine3.23", version.Major},
		{"0.2.3-alpine3.22", "0.2.4-alpine3.23", version.Minor},
		{"1.2.3-debian-12-r9", "1.2.4-debian-13-r0", version.Minor},
		{"1.2.3-debian-12-r9", "1.2.4-debian-12-r10", version.Patch},
		{"1.2.3-20260101", "1.2.4-20260201", version.Minor},
		{"1.2.3-alpine3.22-rc.1", "1.2.4-alpine3.22-rc.2", version.Patch},
		{"1.2.3-alpine3.22-rc.1", "1.2.4-alpine3.23-rc.1", version.Minor},
		{"19.0.0-rc.1", "19.0.1-rc.2", version.Patch},
		{"19.0.0-rc1", "19.0.1-rc2", version.Patch},
		{"v1.30.1-k3s1", "v1.30.2-k3s2", version.Patch},
		{"1.2.3-r4", "1.2.4-r5", version.Patch},
	}
	for _, test := range tests {
		t.Run(fmt.Sprintf("%s to %s", test.from, test.to), func(t *testing.T) {
			t.Parallel()

			if got := version.Classify(test.from, test.to); got != test.want {
				t.Errorf("got %s, want %s", got, test.want)
			}
		})
	}
}

// TestNoPairIsNewerBothWays checks that of two versions at most one is an update of the other.
func TestNoPairIsNewerBothWays(t *testing.T) {
	t.Parallel()

	versions := []string{
		"1", "1.2", "1.2.3", "v1.2.3", "1.2.3.4", "1.2.4", "1.10.0", "2.0.0", "0.9", "1.2.3-r1", "1.2.3-r2", "1.2.3-r10", "1.2.4-r0", "1.2.3-rc.1", "1.2.3-rc.2",
		"1.2.3-rc1", "1.2.4-rc.1", "1.2.3-alpine", "1.2.3-alpine3.9", "1.2.3-alpine3.10", "1.2.4-alpine3.9", "1.2.3+k3s1", "1.2.3-k3s1", "1.2.3-k3s2", "1.2.4-k3s1", "latest", "", "1.2.3-abc1234",
	}
	for _, first := range versions {
		for _, second := range versions {
			if first == second {
				continue
			}
			forward, back := version.Classify(first, second), version.Classify(second, first)
			if forward != version.Unknown && back != version.Unknown || forward == version.Digest {
				t.Errorf("%s to %s is %s and back %s", first, second, forward, back)
			}
		}
	}
}

func TestPrerelease(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]bool{
		"1.2.3": false, "1.2.3-rc.1": true, "1.2.3-b2": true, "18-alpine": false, "1.2.3-beta": true, "3.1-r1": false, "1.2.3-alpine-rc1": true,
	} {
		parsed, ok := version.Parse(text)
		if !ok || parsed.Prerelease() != want {
			t.Errorf("%s: parsed %t, prerelease %t, want %t", text, ok, parsed.Prerelease(), want)
		}
	}
}

func TestStartsWith(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		text, prefix string
		want         bool
	}{
		{"9.1.4", "9.1", true}, {"v9.1.4-rc.1", "9", true}, {"9.1", "9.1", true}, {"9.1.4", "9.10", false}, {"9.10.4", "9.1", false}, {"9.1", "9.1.0", false},
	} {
		parsed, _ := version.Parse(test.text)
		prefix, _ := version.Parse(test.prefix)
		if got := parsed.StartsWith(prefix); got != test.want {
			t.Errorf("%s starts with %s: %t", test.text, test.prefix, got)
		}
	}
}

func TestSameMinor(t *testing.T) {
	t.Parallel()

	parse := func(text string) version.Version {
		parsed, _ := version.Parse(text)
		return parsed
	}
	base := parse("1.2.3")
	for text, want := range map[string]bool{"1.2.9": true, "1.2": true, "1.3.0": false, "2.2.3": false, "1": false} {
		if base.SameMinor(parse(text)) != want || parse(text).SameMinor(base) != want {
			t.Errorf("1.2.3 and %s: want %t", text, want)
		}
	}
	if base.Compare(parse("1.2.9")) >= 0 || base.Compare(parse("1.2.10")) >= 0 || parse("1.10.0").Compare(parse("1.9.0")) <= 0 {
		t.Error("versions are not ordered by their numbers")
	}
}
