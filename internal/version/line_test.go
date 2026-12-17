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
		"moving tag":                  {"1.2", []string{"1.2.4", "1.2", "1.3"}, nil},
		"current is not a version":    {"trixie", []string{"1.2.4"}, nil},
		"build revision of a release": {"v1.30.2-k3s1", []string{"v1.30.3-k3s1", "v1.30.2-k3s2"}, []string{"v1.30.3-k3s1"}},
	} {
		if got := version.NewerInLine(test.current, test.tags); !slices.Equal(got, test.want) {
			t.Errorf("%s: %v, want %v", name, got, test.want)
		}
	}
	for text, want := range map[string]bool{"1.2.3": true, "v1.2.3-alpine": true, "1.2": false, "latest": false, "": false} {
		if version.HasLine(text) != want {
			t.Errorf("HasLine(%q) = %t", text, !want)
		}
	}
}
