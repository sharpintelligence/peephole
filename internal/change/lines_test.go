package change_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

var otherBreaks = map[string]string{"line separator": "\u2028", "paragraph separator": "\u2029", "next line": "\u0085", "lone carriage return": "\r"}

func TestLinesAgree(t *testing.T) {
	t.Parallel()

	for name, character := range otherBreaks {
		for _, content := range []string{"a: 1" + character, character + "a: 1", "a: 1\nb: x" + character + "y\n"} {
			if change.LinesAgree([]byte(content)) {
				t.Errorf("%s in %q is overlooked", name, content)
			}
		}
	}
	for _, content := range []string{"", "a: 1\n", "a: 1\r\nb: 2\r\n", "\r\n", "ä: …\v\f\n"} {
		if !change.LinesAgree([]byte(content)) {
			t.Errorf("%q is refused", content)
		}
	}
}

// TestFilesWithOtherLineBreaksNeedAPerson has ordinary updates in files with
// one of these characters, in which every line number after it is wrong.
func TestFilesWithOtherLineBreaksNeedAPerson(t *testing.T) {
	t.Parallel()

	for name, character := range otherBreaks {
		values := func(version string) string {
			return "note: 'a" + character + "b'\nimage: " + image("web", version) + "\n"
		}
		workflow := func(version string) string { return steps("- name: 'a"+character+"b'", "  run: make", uses(version)) }
		for path, texts := range map[string][2]string{"values.yaml": {values("1.0.0"), values("1.0.1")}, workflowPath: {workflow("v1.2.3"), workflow("v1.2.4")}} {
			plain := [2]string{strings.ReplaceAll(texts[0], character, ""), strings.ReplaceAll(texts[1], character, "")}
			for side, text := range map[string][2]string{"both": texts, "before": {texts[0], plain[1]}, "after": {plain[0], texts[1]}} {
				decision, result := judge(t, []change.File{edited(path, text[0], text[1])})
				explained := slices.ContainsFunc(result.Unexpected, func(line facts.Line) bool { return line.Path == path && strings.HasPrefix(line.Text, "(line breaks)") })
				if decision.CodeOutcome != policy.NeedsPerson || !explained || len(result.Updates) != 0 {
					t.Errorf("%s, %s, %s: outcome = %s\n%s", name, path, side, decision.CodeOutcome, explain(result))
				}
			}
		}
	}
}
