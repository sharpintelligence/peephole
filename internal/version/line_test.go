package version_test

import (
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/version"
)

func TestNewerInLine(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		current string
		tags    []string
		want    []string
	}{
		"higher patch releases":       {"1.2.3", []string{"1.2.2", "1.2.3", "1.2.10", "1.2.4", "1.2.4"}, []string{"1.2.10", "1.2.4"}},
		"newest":                      {"1.2.4", []string{"1.2.3", "1.2.4"}, nil},
		"other lines":                 {"1.2.3", []string{"1.3.0", "2.2.4", "1.1.9", "1.3"}, nil},
		"same suffix":                 {"1.2.3-alpine3.22", []string{"1.2.4-alpine3.22", "1.2.5-alpine3.23", "1.2.5", "1.2.5-slim"}, []string{"1.2.4-alpine3.22"}},
		"a suffix appears":            {"1.2.3", []string{"1.2.4-rc.1", "1.2.4-alpine", "1.2.4+build"}, nil},
		"the v is part of it":         {"v1.2.3", []string{"1.2.4", "v1.2.5"}, []string{"v1.2.5"}},
		"without a v":                 {"1.2.3", []string{"v1.2.4", "1.2.5"}, []string{"1.2.5"}},
		"four numbers":                {"1.2.3.4", []string{"1.2.3.5", "1.2.4", "1.2.4.0"}, []string{"1.2.4.0", "1.2.3.5"}},
		"three numbers, then four":    {"1.2.3", []string{"1.2.3.1"}, nil},
		"not a version":               {"1.2.3", []string{"latest", "1.2.x", "release-1.2.4", "1.2.4_", "sha256-abc", "", "99999999999999999999.2.4"}, nil},
		"two numbers, a release":      {"18.6", []string{"18", "18.5", "18.6", "18.7", "18.10", "19.0", "19.1.2", "17.9.1"}, []string{"18.10", "18.7"}},
		"two numbers with a suffix":   {"18.6-alpine", []string{"18.7", "18.7-alpine", "18.8-trixie", "18.6"}, []string{"18.7-alpine"}},
		"two numbers with a v":        {"v18.6", []string{"18.7", "v18.8"}, []string{"v18.8"}},
		"moving tag":                  {"3.25", []string{"3.25", "3.25.1", "3.26"}, nil},
		"moving tag, same suffix":     {"3.25-slim", []string{"3.25.1-slim", "3.26-slim"}, nil},
		"moving tag, plain release":   {"3.25-slim", []string{"3.25.1", "3.26-slim"}, nil},
		"moving tag, with a v":        {"3.25", []string{"v3.25.1", "3.26"}, nil},
		"moving tag, four numbers":    {"3.25", []string{"3.25.1.4", "3.26"}, nil},
		"only another suffix":         {"18.6", []string{"18.6.1-beta", "18.7"}, []string{"18.7"}},
		"a third number elsewhere":    {"18.6", []string{"18.5.1", "18.7.1", "17.6.1", "18.7"}, []string{"18.7"}},
		"leading zero":                {"22.04", []string{"22.10", "24.04", "22.04.1"}, nil},
		"a leading zero is not newer": {"22.1", []string{"22.04", "22.10"}, []string{"22.10"}},
		"calendar, three numbers":     {"2026.05.1", []string{"2026.05.2"}, nil},
		"one number":                  {"18", []string{"19", "18.7"}, nil},
		"current is not a version":    {"trixie", []string{"1.2.4"}, nil},
		"build revision of a release": {"v1.30.2-k3s1", []string{"v1.30.3-k3s1", "v1.30.2-k3s2"}, []string{"v1.30.3-k3s1"}},
	} {
		if got := version.NewerInLine(test.current, test.tags); !slices.Equal(got, test.want) {
			t.Errorf("%s: %v, want %v", name, got, test.want)
		}
	}
	for text, want := range map[string]bool{"1.2.3": true, "v1.2.3-alpine": true, "18.6": true, "18.6-alpine": true, "22.04": false, "2026.05.1": false, "18": false, "1.0.0": true, "latest": false, "": false} {
		if version.HasLine(text) != want {
			t.Errorf("HasLine(%q) = %t", text, !want)
		}
	}
}
