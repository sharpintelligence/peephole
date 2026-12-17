package change_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
)

func TestMergesThatAreNotFollowed(t *testing.T) {
	t.Parallel()

	const two = "a: &a {x: 1}\nb: &b {<<: *a, y: 1}\n"
	for name, test := range map[string]struct {
		text string
		want bool
	}{
		"no merge":                 {"a: &a {x: 1}\nb: *a\n", false},
		"one level":                {"a: &a {x: 1}\nb: {<<: *a}\n", false},
		"several, one level":       {"a: &a {x: 1}\nb: &b {y: 1}\nc: {<<: [*a, *b, {z: 1}]}\n", false},
		"written in place":         {"a: {<<: {x: 1}}\n", false},
		"not merged any further":   {two, false},
		"two levels":               {two + "c: {<<: *b}\n", true},
		"two levels in a list":     {two + "c: {<<: [*a, *b]}\n", true},
		"two levels in place":      {"a: {<<: {<<: {x: 1}}}\n", true},
		"itself":                   {"a: &a {<<: *a}\n", true},
		"deep in the file":         {two + "c: [{d: {<<: *b}}]\n", true},
		"second document":          {"a: 1\n---\n" + two + "c: {<<: *b}\n", true},
		"two merge keys":           {"a: &a {x: 1}\nb: &b {y: 1}\nc:\n  <<: *a\n  <<: *b\n", true},
		"merge key by its type":    {"a: &a {x: 1}\nb: {!!merge c: *a}\n", true},
		"alias for a list":         {"a: &a [{x: 1}]\nb: {<<: *a}\n", true},
		"merged, with a child one": {"a: &a {x: {<<: {y: 1}}}\nb: {<<: *a}\n", false},
	} {
		if got := change.HasUnfollowedMerge("v.yaml", []byte(test.text)); got != test.want {
			t.Errorf("%s: %t, want %t", name, got, test.want)
		}
	}
	if change.HasUnfollowedMerge("v.txt", []byte(two+"c: {<<: *b}\n")) {
		t.Error("a file that is not YAML has no merges")
	}
}
