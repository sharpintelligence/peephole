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
		{"v1.2.3", "v1.3.0", version.Minor},
		{"^1.2.3", "^2.0.0", version.Major},
		{"1.2", "1.2.1", version.Patch},
		{"v4", "v5", version.Major},
		{"0.3.1", "0.4.0", version.Major},
		{"0.3.1", "0.3.2", version.Patch},
		{"1.2.3", "1.2.3", version.Digest},
		{"v1.2.3", "1.2.3", version.Digest},
		{"", "", version.Digest},
		{"1.2.4", "1.2.3", version.Unknown},
		{"latest", "1.2.3", version.Unknown},
		{"", "1.2.3", version.Unknown},
		{"18.1-alpine", "18.2-alpine", version.Minor},
		{"18-alpine", "18-slim", version.Unknown},
		{"18.1", "18.2-alpine", version.Unknown},
		{"3.1.0-r0", "3.1.0-r1", version.Minor},
		{"1.2.3.4", "1.2.3.5", version.Patch},
		{"2.0.2-0.20261015065741-010543cac1a0", "2.1.0", version.Minor},
		{"1.2.3", "1.2.4-rc.1", version.Unknown},
		{"1.2.4-rc.1", "1.2.4", version.Minor},
		{"v0.0.0-20260102030405-abcdefabcdef", "v0.0.0-20260202030405-123456abcdef", version.Major},
		{"v0.0.0-20260202030405-abcdefabcdef", "v0.0.0-20260102030405-123456abcdef", version.Unknown},
		{"v1.2.4-0.20260102030405-abcdefabcdef", "v1.2.4-0.20260202030405-123456abcdef", version.Major},
		{"v0.0.0-20260102030405-abcdefabcdef", "v1.2.4-0.20260202030405-123456abcdef", version.Unknown},
		{"1.3.0-rootless", "1.3.1", version.Unknown},
		{"18.1-alpine", "18.2", version.Unknown},
		{"99999999999999999999", "1", version.Unknown},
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

func TestPrerelease(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]bool{
		"1.2.3": false, "1.2.3-rc.1": true, "1.2.3b2": true, "18-alpine": false, "1.2.3-beta": true,
		"0.0.0-20260102030405-abcdefabcdef": true, "1.2.4-0.20260102030405-abcdefabcdef": true, "3.1-r1": false,
	} {
		parsed, ok := version.Parse(text)
		if !ok || parsed.Prerelease() != want {
			t.Errorf("%s: parsed %t, prerelease %t, want %t", text, ok, parsed.Prerelease(), want)
		}
	}
}

func TestSameMinor(t *testing.T) {
	t.Parallel()

	base, _ := version.Parse("1.2.3")
	near, _ := version.Parse("1.2.9")
	far, _ := version.Parse("1.3.0")
	if !base.SameMinor(near) || base.SameMinor(far) || base.Compare(near) >= 0 {
		t.Error("1.2.3 should share its minor version with 1.2.9 only, and sort before it")
	}
}
