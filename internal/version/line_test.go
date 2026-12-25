package version_test

import (
	"maps"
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
		"moving tag in two spellings": {"3.10", []string{"3.10.2", "v3.10.3", "3.10.4-rc1", "3.11"}, nil},
		"longer without the suffix":   {"3.25-slim", []string{"3.25.1", "3.26-slim"}, []string{"3.26-slim"}},
		"longer with a v":             {"3.10", []string{"3.10", "v3.10.2", "3.11"}, []string{"3.11"}},
		"longer without the v":        {"v3.10", []string{"3.10.2", "V3.10.2", "v3.11"}, []string{"v3.11"}},
		"longer, a pre-release":       {"3.10", []string{"3.10", "3.10.2-rc1", "3.11"}, []string{"3.11"}},
		"longer with a word":          {"18.6", []string{"18.6.1-beta", "18.7"}, []string{"18.7"}},
		"longer with a leading zero":  {"3.10", []string{"3.10.01", "3.11"}, []string{"3.11"}},
		"two numbers more":            {"3.25", []string{"3.25.1.4", "3.26"}, nil},
		"a date behind it":            {"3.12", []string{"3.12.2026.09.29.02", "3.13"}, nil},
		"more with the suffix":        {"9.8-minimal", []string{"9.8.20260525.0-minimal", "9.9-minimal"}, nil},
		"more with the v":             {"v3.25", []string{"v3.25.1.4", "v3.26"}, nil},
		"more, written differently":   {"3.25", []string{"v3.25.1.4", "3.25.1.4-slim", "3.25.1.4.x", "3.25.1.4.", "3.25..1.4", "3.25.1..4", "3.25.1.4a", "3.26"}, []string{"3.26"}},
		"more without the suffix":     {"3.25-slim", []string{"3.25.1.4", "v3.25.1.4-slim", "3.25.1.4-slim-arm64", "3.25.1.4-arm64-slim", "3.26-slim"}, []string{"3.26-slim"}},
		"dates and an architecture":   {"3.12", []string{"3.12.2024.11.22.17-x86_64", "3.13"}, []string{"3.13"}},
		"anything behind a dot":       {"3.12", []string{"v3.12.x", "3.12.x", "3.12.", "3.13"}, []string{"3.13"}},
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
		{"lambda-python", "3.14", ""},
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
		{"rockylinux", "9.8-minimal", ""},
		{"jenkins", "2.440", ""},
		{"jenkins", "2.440-jdk21-preview", "2.442-jdk21-preview"},
		{"jenkins", "2.440-slim-jdk21-preview", "2.442-slim-jdk21-preview"},
		{"erlang", "18.2", ""},
		{"erlang", "18.2-slim", "18.3-slim"},
		{"erlang", "18.3-slim", ""},
		{"envoy", "v1.31-latest", "v1.33-latest"},
		{"envoy", "v1.33-latest", ""},
	} {
		tags := recordedLists(t)[test.list]
		if !slices.Contains(tags, test.current) {
			t.Errorf("%s does not have %s", test.list, test.current)
		}
		newer := version.NewerInLine(test.current, tags)
		if (len(newer) == 0) != (test.newest == "") || len(newer) > 0 && !strings.HasPrefix(newer[0], test.newest) {
			t.Errorf("%s:%s: newer = %v, want %q", test.list, test.current, newer, test.newest)
		}
	}
}

func TestNewerWithOtherSuffixNumbers(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		current string
		tags    []string
		want    []string
	}{
		"a higher release on a higher base":    {"1.2.3-alpine3.22", []string{"1.2.2-alpine3.22", "1.2.3-alpine3.22", "1.2.4-alpine3.23"}, []string{"1.2.4-alpine3.23"}},
		"the nearest base of the highest":      {"1.2.3-alpine3.22", []string{"1.2.4-alpine3.24", "1.2.5-alpine3.24", "1.2.4-alpine3.23", "1.2.4-alpine3.23", "1.2.5-alpine4.22"}, []string{"1.2.5-alpine3.24", "1.2.5-alpine4.22", "1.2.4-alpine3.23", "1.2.4-alpine3.24"}},
		"bases in the order of their numbers":  {"1.2.3-alpine3.8", []string{"1.2.4-alpine3.10", "1.2.4-alpine3.9"}, []string{"1.2.4-alpine3.9", "1.2.4-alpine3.10"}},
		"written in two ways":                  {"1.2.3-alpine3.22", []string{"1.2.4-alpine3.023", "1.2.4-alpine3.24", "1.2.4-alpine3.23", "1.2.4-alpine3.023"}, []string{"1.2.4-alpine3.023", "1.2.4-alpine3.23", "1.2.4-alpine3.24"}},
		"above the highest of the line":        {"1.2.3-alpine3.22", []string{"1.2.5-alpine3.23", "1.2.4-alpine3.22", "1.2.4-alpine3.23"}, []string{"1.2.5-alpine3.23"}},
		"the line has the same release":        {"1.2.3-alpine3.22", []string{"1.2.4-alpine3.22", "1.2.4-alpine3.23"}, nil},
		"the line has a higher release":        {"1.2.3-alpine3.22", []string{"1.2.4-alpine3.23", "1.2.5-alpine3.22"}, nil},
		"the same release on another base":     {"1.2.3-alpine3.22", []string{"1.2.3-alpine3.23", "1.2.3-alpine3.21"}, nil},
		"a lower release on a higher base":     {"1.2.3-alpine3.22", []string{"1.2.2-alpine3.23", "1.1.9-alpine3.23"}, nil},
		"the base falls":                       {"1.2.3-alpine3.22", []string{"1.2.4-alpine3.21", "1.2.4-alpine2.23", "1.2.4-alpine4.0"}, nil},
		"a build revision starts again":        {"1.2.3-r5", []string{"1.2.4-r0", "1.2.3-r6"}, []string{"1.2.4-r0", "1.2.3-r6"}},
		"a build revision of another release":  {"v1.30.2-k3s2", []string{"v1.30.3-k3s1", "v1.30.2-k3s3", "v1.31.0-k3s1"}, []string{"v1.30.3-k3s1", "v1.30.2-k3s3"}},
		"later builds, the next one first":     {"1.2.3-r5", []string{"1.2.3-r10", "1.2.3-r4", "1.2.3-r5", "1.2.3-r6", "1.2.3-r6"}, []string{"1.2.3-r6", "1.2.3-r10"}},
		"a later build of k3s":                 {"v1.30.2-k3s1", []string{"v1.30.2-k3s2", "v1.30.1-k3s3"}, []string{"v1.30.2-k3s2"}},
		"a later build of rke2":                {"v1.30.2-rke2r1", []string{"v1.30.2-rke2r2", "v1.30.2-rke2r1-linux-amd64"}, []string{"v1.30.2-rke2r2"}},
		"a later build for the same platform":  {"v1.30.2-k3s1-amd64", []string{"v1.30.2-k3s2-amd64", "v1.30.2-k3s2-arm64", "v1.30.2-k3s2"}, []string{"v1.30.2-k3s2-amd64"}},
		"a later build on the same base":       {"1.2.3-debian-12-r5", []string{"1.2.3-debian-12-r6", "1.2.3-debian-13-r0", "1.2.3-debian-13-r6", "1.2.3-debian-11-r9", "1.2.3-debian-012-r7"}, []string{"1.2.3-debian-12-r6"}},
		"a later build of two numbers":         {"18.6-r1", []string{"18.6-r2", "18.5-r3"}, []string{"18.6-r2"}},
		"an earlier build":                     {"1.2.3-r5", []string{"1.2.3-r4", "1.2.3-r05", "1.2.3-r0"}, nil},
		"a later build that no word names":     {"1.2.3-1", []string{"1.2.3-2", "1.2.4-0"}, nil},
		"a later build under another word":     {"4.4-cli-ls43", []string{"4.4-cli-ls49", "4.4-cli-ls43"}, nil},
		"a later build under a similar word":   {"1.2.3-R5", []string{"1.2.3-R6", "1.2.3-r6"}, nil},
		"a later build with a date":            {"1.2.3-20240101", []string{"1.2.3-20240301"}, nil},
		"a later build, another sign before":   {"1.2.3-r5", []string{"1.2.3_r6", "1.2.3.r6", "1.2.3-r.6", "1.2.3-r6-r0"}, nil},
		"a later build, another v":             {"1.2.3-r5", []string{"v1.2.3-r6", "V1.2.3-r6"}, nil},
		"a later build, another count":         {"1.2.3-r5", []string{"1.2.3.0-r6", "1.2-r6"}, nil},
		"a later build below the line":         {"1.2.3-r5", []string{"1.2.4-r5", "1.2.3-r6", "1.2.4-r6"}, nil},
		"a later build of a pre-release":       {"1.2.3-rc1-r1", []string{"1.2.3-rc1-r2"}, nil},
		"a later build of a moving tag":        {"3.12-r1", []string{"3.12.1-r1", "3.12-r2"}, nil},
		"a number without a word":              {"1.3.0-1.22", []string{"1.3.1-1.23", "1.3.1-1.21", "1.3.0-1.23"}, []string{"1.3.1-1.23"}},
		"several words":                        {"1.2.3-debian-12-r9", []string{"1.2.4-debian-13-r0", "1.2.4-debian-11-r10", "1.2.4-ubuntu-13-r0"}, []string{"1.2.4-debian-13-r0"}},
		"two numbers":                          {"17.10-alpine3.22", []string{"17.11-alpine3.23", "17.12-alpine3.23", "18.0-alpine3.23", "17.9-alpine3.23", "17"}, []string{"17.12-alpine3.23", "17.11-alpine3.23"}},
		"four numbers":                         {"1.2.3.4-alpine3.22", []string{"1.2.3.5-alpine3.23", "1.2.4-alpine3.23"}, []string{"1.2.3.5-alpine3.23"}},
		"another word":                         {"1.2.3-bookworm12", []string{"1.2.4-trixie13", "1.2.4-bookworm"}, nil},
		"another word behind it":               {"1.2.3-alpine3.22", []string{"1.2.4-alpine3.23-slim", "1.2.4-slim-alpine3.23"}, nil},
		"another sign between":                 {"1.2.3-alpine3.22", []string{"1.2.4-alpine3-23", "1.2.4-alpine3_23", "1.2.4.alpine3.23", "1.2.4-alpine-3.23"}, nil},
		"a number appears or goes":             {"1.2.3-alpine3.22", []string{"1.2.4-alpine3", "1.2.4-alpine3.23.1", "1.2.4-alpine", "1.2.4"}, nil},
		"no suffix":                            {"1.2.3", []string{"1.2.4-alpine3.23", "1.2.4-r1"}, nil},
		"a suffix without a number":            {"1.2.3-alpine", []string{"1.2.4-alpine3", "1.2.4-slim"}, nil},
		"a pre-release":                        {"1.2.3-rc.1", []string{"1.2.4-rc.2", "1.2.4-rc.1.1"}, nil},
		"a pre-release with its number":        {"1.2.3-beta2", []string{"1.2.4-beta3"}, nil},
		"a pre-release on a base":              {"1.2.3-rc1-alpine3.22", []string{"1.2.4-rc1-alpine3.23"}, nil},
		"build metadata":                       {"1.2.3+build1", []string{"1.2.4+build2"}, nil},
		"a commit hash":                        {"1.2.3-abc1234", []string{"1.2.4-abc1235"}, nil},
		"a piece without an order":             {"1.2.3-arm64v8", []string{"1.2.4-arm64v9"}, nil},
		"the v is part of it":                  {"1.2.3-alpine3.22", []string{"v1.2.4-alpine3.23", "V1.2.4-alpine3.23"}, nil},
		"another count of numbers":             {"1.2.3-alpine3.22", []string{"1.2.4.0-alpine3.23", "1.3-alpine3.23", "2-alpine3.23"}, nil},
		"another minor or major":               {"1.2.3-alpine3.22", []string{"1.3.0-alpine3.23", "2.2.4-alpine3.23"}, nil},
		"another major of two numbers":         {"18.6-alpine3.22", []string{"19.0-alpine3.23", "18.6.1-alpine3"}, nil},
		"a leading zero":                       {"22.04-alpine3.22", []string{"22.10-alpine3.23"}, nil},
		"a leading zero is not newer":          {"22.1-alpine3.22", []string{"22.04-alpine3.23", "22.010-alpine3.23"}, nil},
		"not a version":                        {"1.2.3-alpine3.22", []string{"latest", "alpine3.23", "1.2.x-alpine3.23", "release-1.2.4-alpine3.23", ""}, nil},
		"current is not a version":             {"alpine3.22", []string{"1.2.4-alpine3.23", "alpine3.23"}, nil},
		"moving tag":                           {"3.12-alpine3.22", []string{"3.12.1-alpine3.22", "3.13-alpine3.23"}, nil},
		"longer without the suffix":            {"3.12-alpine3.22", []string{"3.12.1", "v3.12.1-alpine3.22", "3.13-alpine3.23"}, []string{"3.13-alpine3.23"}},
		"moving tag behind another version":    {"1.22-alpine3.22", []string{"2.0.1-1.22-alpine3.22", "1.23-alpine3.23"}, nil},
		"moving tag behind it, without suffix": {"1.22-alpine3.22", []string{"2.0.1-1.22", "1.23-alpine3.23"}, nil},
		"behind an architecture":               {"18.6-alpine3.22", []string{"amd64-18.6-alpine3.22", "18.7-alpine3.23"}, []string{"18.7-alpine3.23"}},
		"a higher tag that moves":              {"3.12-alpine3.22", []string{"3.13-alpine3.23", "3.13.1-alpine3.23", "3.14-alpine3.23", "3.14-alpine3.24", "3.14.0-alpine3.24"}, []string{"3.14-alpine3.23"}},
		"higher tags behind another version":   {"1.22-alpine3.22", []string{"1.23-alpine3.23", "2.0.1-1.23-alpine3.23", "1.24-alpine3.24", "1.24-alpine3.25", "2.0.1-1.24"}, nil},
		"a higher tag with numbers added":      {"9.8-el9", []string{"9.9-el10", "9.9.20260525.0-el10", "9.10-el10"}, []string{"9.10-el10"}},
		"a higher tag, longer in other words":  {"3.12-alpine3.22", []string{"3.13-alpine3.23", "v3.13.1-alpine3.23", "3.13.1", "3.13.1-alpine3.24", "3.13.01-alpine3.23", "amd64-3.13-alpine3.23"}, []string{"3.13-alpine3.23"}},
		"a later build that moves":             {"18.6-r1", []string{"18.6-r2", "18.6.1-r2", "18.6-r3"}, []string{"18.6-r3"}},
	} {
		if got := version.NewerWithOtherSuffixNumbers(test.current, test.tags); !slices.Equal(got, test.want) {
			t.Errorf("%s: %v, want %v", name, got, test.want)
		}
		for _, newer := range version.NewerWithOtherSuffixNumbers(test.current, test.tags) {
			if slices.Contains(version.NewerInLine(test.current, test.tags), newer) || version.Classify(test.current, newer) == version.Unknown {
				t.Errorf("%s: %s is in the line or no update", name, newer)
			}
		}
	}
}

// TestRecordedListsWithOtherSuffixNumbers asks about every tag of every list
// and names all that have a newer release or a later build with other numbers
// in the suffix.
func TestRecordedListsWithOtherSuffixNumbers(t *testing.T) {
	t.Parallel()

	const (
		after17 = "17.12-alpine3.23 17.12-alpine3.24 17.12-alpine3.25 17.11-alpine3.23 17.11-alpine3.24"
		after18 = "18.7-alpine3.23 18.7-alpine3.24 18.7-alpine3.25 18.6-alpine3.23 18.6-alpine3.24"
		onward  = " 18.4-alpine3.22 18.4-alpine3.23 18.4-alpine3.24 18.3-alpine3.22 18.3-alpine3.23 18.2-alpine3.22 18.2-alpine3.23"
		after29 = "1.29.11-debian-12-r0 1.29.11-debian-12-r1"
		weekly  = "2.481-jdk17 2.481-jdk21 2.480-jdk17 2.480-jdk21 2.464-jdk17 2.464-jdk21 2.463-jdk17 2.463-jdk21"
	)
	want := map[string]string{
		"postgres:17.10-alpine3.22":                  after17,
		"postgres:17.9-alpine3.22":                   after17,
		"postgres:18.0-alpine3.21":                   after18 + onward,
		"postgres:18.1-alpine3.21":                   after18 + onward,
		"postgres:18.0-alpine3.22":                   after18,
		"postgres:18.1-alpine3.22":                   after18,
		"postgres:18.2-alpine3.22":                   after18,
		"postgres:18.3-alpine3.22":                   after18,
		"postgres:18.4-alpine3.22":                   after18,
		"devcontainers-go:1.3.0-1.22":                "1.3.1-1.23",
		"devcontainers-go:1.3.0-1.22-bookworm":       "1.3.1-1.23-bookworm",
		"jenkins-jdk:2.460-jdk11":                    weekly,
		"jenkins-jdk:2.461-jdk11":                    weekly,
		"kubectl:1.29.9-debian-12-r2":                after29,
		"kubectl:1.29.9-debian-12-r3":                after29,
		"kubectl:1.29.10-debian-12-r2":               after29 + " 1.29.10-debian-12-r3 1.29.10-debian-12-r4",
		"kubectl:1.29.10-debian-12-r3":               after29 + " 1.29.10-debian-12-r4",
		"kubectl:1.29.10-debian-12-r4":               after29,
		"kubectl:1.29.11-debian-12-r0":               "1.29.11-debian-12-r1",
		"k3s:v1.30.14-k3s1":                          "v1.30.14-k3s2",
		"k3s:v1.30.14-k3s1-amd64":                    "v1.30.14-k3s2-amd64",
		"k3s:v1.30.14-k3s1-arm":                      "v1.30.14-k3s2-arm",
		"k3s:v1.30.14-k3s1-arm64":                    "v1.30.14-k3s2-arm64",
		"rke2-runtime:v1.30.14-rke2r1":               "v1.30.14-rke2r2",
		"rke2-runtime:v1.30.14-rke2r1-linux-amd64":   "v1.30.14-rke2r2-linux-amd64",
		"rke2-runtime:v1.30.14-rke2r1-windows-amd64": "v1.30.14-rke2r2-windows-amd64",
	}
	found := map[string]string{}
	for list, tags := range recordedLists(t) {
		for _, current := range tags {
			if newer := version.NewerWithOtherSuffixNumbers(current, tags); len(newer) > 0 {
				found[list+":"+current] = strings.Join(newer, " ")
			}
		}
	}
	if !maps.Equal(found, want) {
		t.Errorf("found %v, want %v", found, want)
	}
}

func recordedLists(t *testing.T) map[string][]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "*.txt"))
	if err != nil || len(files) == 0 {
		t.Fatalf("lists = %v, %v", files, err)
	}
	lists := map[string][]string{}
	for _, file := range files {
		content, err := os.ReadFile(file) //nolint:gosec // a recorded list
		if err != nil {
			t.Fatal(err)
		}
		lists[strings.TrimSuffix(filepath.Base(file), ".txt")] = strings.Fields(string(content))
	}
	return lists
}

// TestOnlyNamedKindsOfTagsShowThatATagOfTwoNumbersMoves asks about every tag
// of two numbers in every recorded list and in a list of spellings. A tag
// shows a move only if it ends in the pin behind another version or if it is
// the pin with numbers added, and never if it showed none before. Unless a tag
// behind another version settles it, content is compared wherever the list
// leaves nothing newer.
func TestOnlyNamedKindsOfTagsShowThatATagOfTwoNumbersMoves(t *testing.T) {
	t.Parallel()

	lists := recordedLists(t)
	lists["spellings"] = spellings()
	shown, narrowed := 0, 0
	for list, tags := range lists {
		for _, current := range tags {
			if !version.TwoNumbers(current) {
				continue
			}
			moves := false
			for _, tag := range tags {
				alone := []string{tag}
				switch {
				case !version.ShowsMove(current, alone):
					if version.ShowedMoveBefore(current, tag) {
						narrowed++
					}
					continue
				case !version.ShowedMoveBefore(current, tag):
					t.Errorf("%s:%s: %s shows a move and showed none before", list, current, tag)
				case version.LongerRelease(current, alone) != tag && !version.StandsBehindVersion(current, tag) && !version.AddsNumbers(current, tag):
					t.Errorf("%s:%s: %s shows a move and is of no named kind", list, current, tag)
				}
				moves = true
				shown++
			}
			settled := slices.ContainsFunc(tags, func(tag string) bool { return version.StandsBehindVersion(current, tag) })
			switch {
			case moves != version.ShowsMove(current, tags):
				t.Errorf("%s:%s: the list shows a move: %t, one of its tags: %t", list, current, !moves, moves)
			case moves && len(version.NewerInLine(current, tags))+len(version.NewerWithOtherSuffixNumbers(current, tags)) > 0:
				t.Errorf("%s:%s: it moves and has newer releases", list, current)
			case moves && !settled && version.LongerRelease(current, tags) == "":
				t.Errorf("%s:%s: nothing is newer and no content is compared", list, current)
			}
		}
	}
	if shown == 0 || narrowed == 0 {
		t.Errorf("%d tags show a move and %d no longer do", shown, narrowed)
	}
}

func spellings() []string {
	return []string{
		"3.10", "v3.10", "V3.10", "3.10-slim", "v3.10-slim", "3.10-rc1", "3.10-alpine3.22", "3.11", "v3.11", "3.11-slim",
		"3.10.0", "3.10.2", "v3.10.2", "V3.10.2", "vv3.10.2", "3.10.2-rc1", "3.10.2-slim", "v3.10.2-slim", "3.10.2-slim-arm64", "3.10.2-alpine3.22",
		"3.10.01", "3.10.x", "3.10.", "3.10.2_", "3.10.1.4", "v3.10.1.4", "3.10.1.4-slim", "3.10.1.4.5", "3.10.01.4",
		"3.10.2024.01.02.03", "3.10.2024.01.02.03-slim", "3.10.2024.01.02.03-x86_64", "v3.10.2024.01.02.03",
		"1-3.10", "v2.0-3.10", "2.0.1-3.10-slim", "2.0-3.10.2", "amd64-3.10", "3.10-slim.1", "3.10-slim-1.2",
		"3.100.1", "3.1.1", "13.10.1", "3.10.1.4.x", "3.10.1.x", "3.10..1.4", "3.10.1.4-", "3.10.1..4",
		"3.10.5x", "3.10.1.5x", "3.10.4.7.5x", "3.10.5.6x", "3.10.1.2.5.6x", "v3.10.5x", "v3.10.1.2.5x", "3.10.5-slim", "3.10.5",
		"4.2", "v4.2", "4.2-slim", "4.2-rc1", "4.3", "4.2.1.4", "4.2.01.4", "4.2.1.04", "4.2.1.4.5-slim", "4.2.1.4-slim", "4.2.1.4-slim-arm64",
		"4.2.1.1234567890123456789", "v4.2.2024.01.02.03", "v4.2.1.1", "4.2.1.4-rc1", "4.2.x.1", "5.1", "5.1.1.1", "2.0-5.1",
	}
}

// TestContentIsComparedOnlyWhereTheListAloneShowedAMoveBefore asks about every
// tag of every recorded list and of the list of spellings. Where content was
// compared before, it is compared with the same tag. Where it is compared now
// and was not, the tag adds numbers and the list alone left nothing newer, so
// that the comparison can only add a hold. A tag that adds numbers is always
// compared unless a tag behind another version settles it.
func TestContentIsComparedOnlyWhereTheListAloneShowedAMoveBefore(t *testing.T) {
	t.Parallel()

	lists := recordedLists(t)
	lists["spellings"] = spellings()
	added := map[string]string{}
	for list, tags := range lists {
		for _, current := range tags {
			before, longer := version.LongerReleaseBefore(current, tags), version.LongerRelease(current, tags)
			adds := version.TwoNumbers(current) && slices.ContainsFunc(tags, func(tag string) bool { return version.AddsNumbers(current, tag) })
			settled := slices.ContainsFunc(tags, func(tag string) bool { return version.StandsBehindVersion(current, tag) })
			switch {
			case adds && !settled && longer == "":
				t.Errorf("%s:%s: tags add numbers and no content is compared", list, current)
			case before != "" && longer != before:
				t.Errorf("%s:%s: compared with %q, before with %q", list, current, longer, before)
			case before != "" || longer == "":
			case !version.AddsNumbers(current, longer) || !version.ShowsMove(current, tags):
				t.Errorf("%s:%s: compared with %q, which showed no move before", list, current, longer)
			case len(version.NewerInLine(current, tags))+len(version.NewerWithOtherSuffixNumbers(current, tags)) > 0:
				t.Errorf("%s:%s: compared with %q and has newer releases by the list alone", list, current, longer)
			default:
				added[list+":"+current] = longer
			}
		}
	}
	want := map[string]string{
		"lambda-python:3.12":     "3.12.2026.09.29.02",
		"lambda-python:3.13":     "3.13.2026.09.28.23",
		"lambda-python:3.14":     "3.14.2026.12.11.01",
		"rockylinux:9.8":         "9.8.20260525.0",
		"rockylinux:9.8-minimal": "9.8.20260525.0-minimal",
		"rockylinux:9.9":         "9.9.20261112.0",
		"rockylinux:9.9-minimal": "9.9.20261112.0-minimal",
		"spellings:4.2":          "4.2.1.1234567890123456789",
		"spellings:4.2-rc1":      "4.2.1.4-rc1",
		"spellings:4.2-slim":     "4.2.1.4.5-slim",
		"spellings:v4.2":         "v4.2.2024.01.02.03",
	}
	if !maps.Equal(added, want) {
		t.Errorf("content is compared in addition for %v, want %v", added, want)
	}
}

// TestOneReadingOfAListShowsTheSameMoves asks about every tag of every
// recorded list and of the list of spellings, first with every tag alone
// beside it and then with the whole list.
func TestOneReadingOfAListShowsTheSameMoves(t *testing.T) {
	t.Parallel()

	lists := recordedLists(t)
	lists["spellings"] = spellings()
	moving, staying := 0, 0
	for list, tags := range lists {
		for _, current := range tags {
			for _, tag := range tags {
				if alone := []string{tag}; version.ShowsMove(current, alone) != version.ShowsMoveInOneReading(current, alone) {
					t.Errorf("%s:%s beside %s: it moves: %t", list, current, tag, version.ShowsMove(current, alone))
				}
			}
			moves := version.ShowsMove(current, tags)
			if moves != version.ShowsMoveInOneReading(current, tags) {
				t.Errorf("%s:%s: it moves: %t", list, current, moves)
			}
			if moves {
				moving++
			} else {
				staying++
			}
		}
	}
	if moving == 0 || staying == 0 {
		t.Errorf("%d tags move and %d do not", moving, staying)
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
		"one number more":              {"3.10", []string{"3.9", "3.10", "3.10.1", "3.10.2", "3.10.10"}, "3.10.10", []string{"3.10.10", "3.10.2", "3.10.1"}},
		"and higher ones of the line":  {"3.10", []string{"3.10.1", "3.11", "3.11.4", "3.9.9", "4.0", "3.12"}, "3.10.1", []string{"3.12", "3.11", "3.10.1"}},
		"the first of them":            {"3.10", []string{"3.10.0", "3.10.0"}, "3.10.0", []string{"3.10.0"}},
		"same suffix":                  {"3.10-slim", []string{"3.10.1", "3.10.2-slim", "3.10.3-alpine", "3.11-slim", "3.11"}, "3.10.2-slim", []string{"3.11-slim", "3.10.2-slim"}},
		"with a v":                     {"v3.10", []string{"3.10.3", "v3.10.2", "V3.10.4", "v3.11"}, "v3.10.2", []string{"v3.11", "v3.10.2"}},
		"without a v":                  {"3.10", []string{"v3.10.3"}, "", nil},
		"another suffix only":          {"3.10", []string{"3.10.1-alpine", "3.11"}, "", nil},
		"two numbers more":             {"3.10", []string{"3.10.1.4", "3.10.2024.11.22", "3.11"}, "3.10.2024.11.22", []string{"3.11", "3.10.2024.11.22"}},
		"more beside a higher one":     {"3.25", []string{"3.25", "3.25.1.4", "3.26"}, "3.25.1.4", []string{"3.26", "3.25.1.4"}},
		"more with the suffix":         {"9.8-minimal", []string{"9.8.20260525.0", "9.8.20260525.0-minimal", "9.8.20260601.0-ubi", "9.9", "9.9-minimal"}, "9.8.20260525.0-minimal", []string{"9.9-minimal", "9.8.20260525.0-minimal"}},
		"more with the v":              {"v3.25", []string{"3.25.1.5", "v3.25.1.4", "V3.25.1.6", "v3.26"}, "v3.25.1.4", []string{"v3.26", "v3.25.1.4"}},
		"more, written differently":    {"3.25", []string{"v3.25.1.4", "3.25.1.4-slim", "3.25.1.4-arm64", "3.25.1.4.x", "3.25.1..4", "3.26"}, "", nil},
		"one more beside more":         {"18.3", []string{"18.3.4", "18.3.4.11", "18.3.9.9", "18.3.2"}, "18.3.4", []string{"18.3.4", "18.3.2"}},
		"more, leading zeros highest":  {"3.12", []string{"3.12.2025.1.1.1", "3.12.2026.09.29.02", "3.12.2026.9.28.2", "3.13"}, "3.12.2026.09.29.02", []string{"3.13"}},
		"more, in several counts":      {"3.25", []string{"3.25.1.4", "3.25.1.4.5", "3.25.1.3.9", "3.25.1.4.5"}, "3.25.1.4.5", []string{"3.25.1.4.5"}},
		"more, lower ones of its line": {"3.25", []string{"3.25.2.1", "3.25.1.4", "3.25.1.9", "3.25.2.1.0", "3.24.9.9"}, "3.25.2.1.0", []string{"3.25.2.1.0"}},
		"more, all of one count":       {"3.25", []string{"3.25.1.4", "3.25.2.1", "3.25.1.9", "3.25.01.9", "3.26"}, "3.25.2.1", []string{"3.26", "3.25.2.1", "3.25.1.9", "3.25.1.4"}},
		"more, zeros above the rest":   {"3.25", []string{"3.25.2.01", "3.25.1.4", "3.25.1.9"}, "3.25.2.01", nil},
		"more, by number and no text":  {"3.25", []string{"3.25.9.1", "3.25.10.1", "3.25.2.99"}, "3.25.10.1", []string{"3.25.10.1", "3.25.9.1", "3.25.2.99"}},
		"more, equally high":           {"3.25", []string{"3.25.1.04", "3.25.1.4", "3.25.01.4"}, "3.25.1.4", []string{"3.25.1.4"}},
		"more, eighteen digits":        {"3.25", []string{"3.25.1.4", "3.25.123456789012345678.0"}, "3.25.123456789012345678.0", []string{"3.25.123456789012345678.0", "3.25.1.4"}},
		"more, without an order":       {"3.25", []string{"3.25.9.9", "3.25.1.1234567890123456789", "3.25.1.9999999999999999999", "3.25.0000000000000000001.1", "3.26"}, "3.25.1.9999999999999999999", []string{"3.26", "3.25.1.9999999999999999999"}},
		"more, two without an order":   {"3.25", []string{"3.25.1.1234567890123456789", "3.25.9.9", "3.25.8.8", "3.25.2.1234567890123456789"}, "3.25.2.1234567890123456789", []string{"3.25.2.1234567890123456789", "3.25.1.1234567890123456789"}},
		"more behind another version":  {"3.25", []string{"3.25.1.4", "1.1-3.25", "3.26"}, "", nil},
		"more than three numbers":      {"3.25.1", []string{"3.25.1.4.5", "3.25.2"}, "", nil},
		"a leading zero":               {"3.10", []string{"3.10.01", "3.11"}, "", nil},
		"beside a leading zero":        {"3.10", []string{"3.10.01", "3.10.1.4", "3.10.2-rc.1", "3.10.1"}, "3.10.1", []string{"3.10.1"}},
		"not a number":                 {"3.10", []string{"3.10.x", "3.10.", "3.10.1_", "3.11"}, "", nil},
		"another minor":                {"3.10", []string{"3.1.1", "3.100.1", "3.11.1", "13.10.1"}, "", nil},
		"behind another version":       {"3.10", []string{"3.10.1", "1.1-3.10", "3.11"}, "", nil},
		"behind it, without suffix":    {"3.10-slim", []string{"3.10.1-slim", "2.0-3.10"}, "", nil},
		"behind an architecture":       {"3.10", []string{"3.10.1", "amd64-3.10"}, "3.10.1", []string{"3.10.1"}},
		"three numbers":                {"3.10.1", []string{"3.10.1.1", "3.10.2"}, "", nil},
		"one number":                   {"3", []string{"3.1", "3.1.1"}, "", nil},
		"a date":                       {"22.04", []string{"22.04.1", "22.10"}, "", nil},
		"not a version":                {"latest", []string{"3.10.1"}, "", nil},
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
		{"rockylinux", "9.8", "9.8.20260525.0", []string{"9.9", "9.8.20260525.0"}},
		{"rockylinux", "9.9-minimal", "9.9.20261112.0-minimal", []string{"9.9.20261112.0-minimal"}},
		{"postgres", "18.6", "", nil},
		{"lambda-python", "3.12", "3.12.2026.09.29.02", []string{"3.15", "3.14", "3.13"}},
		{"erlang", "18.3", "18.3.4", []string{"18.3.4", "18.3.3", "18.3.2"}},
		{"devcontainers-python", "3.12", "", nil},
		{"devcontainers-go", "1.22", "", nil},
		{"jenkins", "2.440-jdk21-preview", "", nil},
		{"erlang", "18.2-slim", "", nil},
		{"erlang", "18.3-slim", "18.3.4-slim", []string{"18.3.4-slim"}},
		{"envoy", "v1.31-latest", "", nil},
	} {
		tags := recordedLists(t)[test.list]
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
	tags := []string{"1.2.3-alpine3.22", "1.2.4-alpine3.23", "1.2.4-alpine3.24", "1.2.9-alpine3.22", "1.3.0-alpine3.23", "1.2.5-alpine3.23", "latest"}
	if got, want := version.InLines([]string{"1.2.3-alpine3.22", "1.2.4-alpine3.23", "latest"}, tags), []string{"1.2.3-alpine3.22", "1.2.4-alpine3.23", "1.2.9-alpine3.22", "1.2.5-alpine3.23"}; !slices.Equal(got, want) {
		t.Errorf("in the lines: %v, want %v", got, want)
	}
	if got := version.InLines(nil, tags); got != nil {
		t.Errorf("in no line: %v", got)
	}
}
