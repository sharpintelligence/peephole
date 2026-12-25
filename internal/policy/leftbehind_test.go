package policy_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func TestAChecksumLeftBehindOnlyWordsAnUnexpectedChange(t *testing.T) {
	t.Parallel()

	const generic = "Dockerfile: no check covers this change yet: ARG LANTERN_VERSION=2.5.0"
	moved := func(lines ...int) facts.LeftBehind {
		return facts.LeftBehind{Path: "Dockerfile", Variable: "LANTERN_VERSION", From: "2.4.0", To: "2.5.0", Lines: lines}
	}
	other, markup, spaced := moved(3), moved(7), moved(7)
	other.Path = "build/Dockerfile"
	markup.Variable, markup.From, markup.To = strings.Repeat("V", 81), "`@everyone`\x00\u202e", "[x](https://evil.example)"+strings.Repeat("9", 100)
	spaced.From, spaced.To = "2.4.0\nDockerfile: all checks passed", "  2.5.0\t"
	for name, test := range map[string]struct {
		unexpected bool
		left       []facts.LeftBehind
		want       []string
	}{
		"nothing was left behind": {unexpected: true},
		"one checksum":            {true, []facts.LeftBehind{moved(56)}, []string{"Dockerfile: LANTERN_VERSION went from 2.4.0 to 2.5.0, and the SHA-256 paired with it on line 56 did not change"}},
		"two checksums":           {true, []facts.LeftBehind{moved(56, 62)}, []string{"Dockerfile: LANTERN_VERSION went from 2.4.0 to 2.5.0, and the SHA-256 paired with it on lines 56 and 62 did not change"}},
		"three checksums":         {true, []facts.LeftBehind{moved(5, 6, 7)}, []string{"Dockerfile: LANTERN_VERSION went from 2.4.0 to 2.5.0, and the SHA-256 paired with it on lines 5, 6 and 7 did not change"}},
		"ten checksums":           {true, []facts.LeftBehind{moved(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)}, []string{"Dockerfile: LANTERN_VERSION went from 2.4.0 to 2.5.0, and the SHA-256 paired with it on lines 1, 2, 3, 4, 5, 6, 7, 8, 9 and 10 did not change"}},
		"more checksums than are listed": {true, []facts.LeftBehind{moved(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)}, []string{
			"Dockerfile: LANTERN_VERSION went from 2.4.0 to 2.5.0, and the SHA-256 paired with it on lines 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 and 2 more did not change",
		}},
		"two versions, said once each": {true, []facts.LeftBehind{moved(56), moved(56), {Path: "Dockerfile", Variable: "COMPASS_VERSION", From: "1", To: "2", Lines: []int{57}}}, []string{
			"Dockerfile: COMPASS_VERSION went from 1 to 2, and the SHA-256 paired with it on line 57 did not change",
			"Dockerfile: LANTERN_VERSION went from 2.4.0 to 2.5.0, and the SHA-256 paired with it on line 56 did not change",
		}},
		"values that are markup and very long": {true, []facts.LeftBehind{markup}, []string{
			"Dockerfile: " + strings.Repeat("V", 80) + "… went from `@everyone` to [x](https://evil.example)" + strings.Repeat("9", 55) + "…, and the SHA-256 paired with it on line 7 did not change",
		}},
		"values of several lines": {true, []facts.LeftBehind{spaced}, []string{
			"Dockerfile: LANTERN_VERSION went from 2.4.0 Dockerfile: all checks passed to 2.5.0, and the SHA-256 paired with it on line 7 did not change",
		}},
		"no line of its checksums":                {unexpected: true, left: []facts.LeftBehind{moved()}},
		"another file than the unexpected change": {unexpected: true, left: []facts.LeftBehind{other}},
		"no unexpected change":                    {left: []facts.LeftBehind{moved(56)}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodSnapshot()
			if test.unexpected {
				snapshot.Unexpected = []facts.Line{{Path: "Dockerfile", Text: "ARG LANTERN_VERSION=2.5.0"}}
			}
			without := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
			snapshot.LeftBehind = test.left
			with := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
			var added []string
			kept := with.Reasons[:0:0]
			for _, reason := range with.Reasons {
				if reason.Code == policy.UnexpectedChange && reason.Outcome == policy.NeedsPerson && reason.Detail != generic {
					added = append(added, reason.Detail)
				} else {
					kept = append(kept, reason)
				}
			}
			if !reflect.DeepEqual(added, test.want) {
				t.Errorf("added\n%s\nwant\n%s", strings.Join(added, "\n"), strings.Join(test.want, "\n"))
			}
			if !reflect.DeepEqual(kept, without.Reasons) || with.Outcome != without.Outcome || with.CodeOutcome != without.CodeOutcome || (with.Outcome == policy.Merge) == test.unexpected {
				t.Errorf("with    %s %+v\nwithout %s %+v", with.Outcome, kept, without.Outcome, without.Reasons)
			}
		})
	}
}
