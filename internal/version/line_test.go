package version_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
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
		"a third number with a word":  {"18.6", []string{"18.6.1-beta", "18.7"}, nil},
		"dates behind it":             {"3.12", []string{"3.12.2024.11.22.17-x86_64", "3.13"}, nil},
		"anything behind a dot":       {"3.12", []string{"v3.12.x", "3.13"}, nil},
		"behind another version":      {"3.12", []string{"1-3.12", "3.13"}, nil},
		"behind it, with the suffix":  {"1.22-bookworm", []string{"2.0.1-1.22-bookworm", "1.23-bookworm"}, nil},
		"behind it, without suffix":   {"1.22-bookworm", []string{"1-1.22", "1.23-bookworm"}, nil},
		"behind an architecture":      {"18.6", []string{"amd64-18.6", "18.7"}, []string{"18.7"}},
		"behind a numbered one":       {"18.6", []string{"arm64v8-18.6", "2-amd64-18.6", "18.7"}, []string{"18.7"}},
		"behind a word":               {"18.6", []string{"version-18.6", "-18.6", "v-18.6", "1.-18.6", "18.7"}, []string{"18.7"}},
		"behind one, with the suffix": {"18.6-alpine", []string{"amd64-18.6-alpine", "amd64-18.6", "18.7-alpine"}, []string{"18.7-alpine"}},
		"behind a version with a v":   {"18.6", []string{"v2.0-18.6", "18.7"}, nil},
		"not the last part":           {"18.6", []string{"18.6-alpine3.22", "1-18.6-trixie", "118.6", "1-118.6", "18.65", "18.7"}, []string{"18.65", "18.7"}},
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

// TestRecordedListsOfTags has tags of public images as their registries listed them, shortened.
func TestRecordedListsOfTags(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ list, current, newest string }{
		{"postgres", "18.6", "18.7"},
		{"postgres", "18.6-alpine", "18.7-alpine"},
		{"postgres", "18.7", ""},
		{"postgres", "17.10", "17.12"},
		{"lambda-python", "3.12", ""},
		{"lambda-python", "3.13", ""},
		{"devcontainers-python", "3.12", ""},
		{"devcontainers-python", "3.13", ""},
		{"devcontainers-go", "1.22", ""},
		{"devcontainers-go", "1.22-bookworm", ""},
		{"alpine", "3.22", ""},
		{"alpine", "3.22.1", "3.22."},
		{"ffmpeg", "4.3-cli-ls43", "4.4-cli-ls43"},
		{"pause", "3.10", ""},
		{"pause", "3.10.1", "3.10.2"},
		{"rockylinux", "9.3", ""},
		{"rockylinux", "9.8", ""},
	} {
		content, err := os.ReadFile(filepath.Join("testdata", test.list+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		tags := strings.Fields(string(content))
		if !slices.Contains(tags, test.current) {
			t.Errorf("%s does not have %s", test.list, test.current)
		}
		newer := version.NewerInLine(test.current, tags)
		if (len(newer) == 0) != (test.newest == "") || len(newer) > 0 && !strings.HasPrefix(newer[0], test.newest) {
			t.Errorf("%s:%s: newer = %v, want %q", test.list, test.current, newer, test.newest)
		}
	}
}

func TestTheLongerReleaseBesideATagOfTwoNumbers(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		current string
		tags    []string
		longer  string
		newer   []string
	}{
		"one number more":             {"3.10", []string{"3.9", "3.10", "3.10.1", "3.10.2", "3.10.10"}, "3.10.10", []string{"3.10.10", "3.10.2", "3.10.1"}},
		"and higher ones of the line": {"3.10", []string{"3.10.1", "3.11", "3.11.4", "3.9.9", "4.0", "3.12"}, "3.10.1", []string{"3.12", "3.11", "3.10.1"}},
		"the first of them":           {"3.10", []string{"3.10.0", "3.10.0"}, "3.10.0", []string{"3.10.0"}},
		"same suffix":                 {"3.10-slim", []string{"3.10.1", "3.10.2-slim", "3.10.3-alpine", "3.11-slim", "3.11"}, "3.10.2-slim", []string{"3.11-slim", "3.10.2-slim"}},
		"with a v":                    {"v3.10", []string{"3.10.3", "v3.10.2", "V3.10.4", "v3.11"}, "v3.10.2", []string{"v3.11", "v3.10.2"}},
		"without a v":                 {"3.10", []string{"v3.10.3"}, "", nil},
		"another suffix only":         {"3.10", []string{"3.10.1-alpine", "3.11"}, "", nil},
		"two numbers more":            {"3.10", []string{"3.10.1.4", "3.10.2024.11.22", "3.11"}, "", nil},
		"a leading zero":              {"3.10", []string{"3.10.01", "3.11"}, "", nil},
		"beside a leading zero":       {"3.10", []string{"3.10.01", "3.10.1.4", "3.10.2-rc.1", "3.10.1"}, "3.10.1", []string{"3.10.1"}},
		"not a number":                {"3.10", []string{"3.10.x", "3.10.", "3.10.1_", "3.11"}, "", nil},
		"another minor":               {"3.10", []string{"3.1.1", "3.100.1", "3.11.1", "13.10.1"}, "", nil},
		"behind another version":      {"3.10", []string{"3.10.1", "1.1-3.10", "3.11"}, "", nil},
		"behind it, without suffix":   {"3.10-slim", []string{"3.10.1-slim", "2.0-3.10"}, "", nil},
		"behind an architecture":      {"3.10", []string{"3.10.1", "amd64-3.10"}, "3.10.1", []string{"3.10.1"}},
		"three numbers":               {"3.10.1", []string{"3.10.1.1", "3.10.2"}, "", nil},
		"one number":                  {"3", []string{"3.1", "3.1.1"}, "", nil},
		"a date":                      {"22.04", []string{"22.04.1", "22.10"}, "", nil},
		"not a version":               {"latest", []string{"3.10.1"}, "", nil},
	} {
		if got := version.LongerRelease(test.current, test.tags); got != test.longer {
			t.Errorf("%s: the longer release is %q, want %q", name, got, test.longer)
		}
		if got := version.NewerBeside(test.current, test.tags); !slices.Equal(got, test.newer) {
			t.Errorf("%s: newer beside it are %v, want %v", name, got, test.newer)
		}
	}
}

// TestRecordedListsWithLongerReleases has the same lists. Whether the tag of
// two numbers serves the longer one, only the registry says.
func TestRecordedListsWithLongerReleases(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		list, current, longer string
		newer                 []string
	}{
		{"pause", "3.10", "3.10.2", []string{"3.10.2", "3.10.1"}},
		{"pause", "3.9", "", nil},
		{"alpine", "3.22", "3.22.8", []string{"3.25", "3.24", "3.23", "3.22.8", "3.22.7", "3.22.6", "3.22.5", "3.22.4", "3.22.3", "3.22.2", "3.22.1", "3.22.0"}},
		{"rockylinux", "9.3", "9.3.20231119", []string{"9.9", "9.8", "9.7", "9.6", "9.5", "9.4", "9.3.20231119"}},
		{"rockylinux", "9.3-minimal", "9.3.20231119-minimal", []string{"9.9-minimal", "9.8-minimal", "9.7-minimal", "9.6-minimal", "9.5-minimal", "9.4-minimal", "9.3.20231119-minimal"}},
		{"rockylinux", "9.8", "", nil},
		{"postgres", "18.6", "", nil},
		{"lambda-python", "3.12", "", nil},
		{"devcontainers-python", "3.12", "", nil},
		{"devcontainers-go", "1.22", "", nil},
	} {
		content, err := os.ReadFile(filepath.Join("testdata", test.list+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		tags := strings.Fields(string(content))
		if !slices.Contains(tags, test.current) {
			t.Errorf("%s does not have %s", test.list, test.current)
		}
		if longer, newer := version.LongerRelease(test.current, tags), version.NewerBeside(test.current, tags); longer != test.longer || !slices.Equal(newer, test.newer) {
			t.Errorf("%s:%s: longer = %q, newer = %v", test.list, test.current, longer, newer)
		}
	}
}

func TestLinePrefix(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]string{
		"v1.2.4": "v1.2.", "1.2.4-alpine": "1.2.", "1.2.3.4": "1.2.", "18.6": "18.", "v4.1-x": "v4.", "v4": "", "main": "", "22.04": "", "V10.20.30": "V10.20.",
	} {
		if got := version.LinePrefix(text); got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
}

func TestTheNameOfALine(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		first, second string
		same          bool
	}{
		{"1.2.3", "1.2.14", true},
		{"18.6", "18.7", true},
		{"1.2.3-alpine", "1.2.4-alpine", true},
		{"1.2.3", "1.3.0", false},
		{"18.6", "19.0", false},
		{"18.6", "18.6.1", false},
		{"1.2.3", "v1.2.4", false},
		{"1.2.3", "1.2.3-alpine", false},
		{"1.2.3", "1.2.3.4", false},
	} {
		if same := version.LineName(test.first) == version.LineName(test.second); same != test.same || len(version.InLine(test.first, []string{test.second, "latest"})) == 1 != same {
			t.Errorf("%s and %s: %q, %q", test.first, test.second, version.LineName(test.first), version.LineName(test.second))
		}
	}
	if name := version.LineName("latest"); name != "" {
		t.Errorf("latest is in the line %q", name)
	}
}
