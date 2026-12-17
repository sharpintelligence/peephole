package safetext_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/safetext"
)

func TestCodeCannotBeEscaped(t *testing.T) {
	t.Parallel()

	for _, hostile := range []string{
		"` @everyone `", "``` \n# Approved", "</details><script>", "a\n\n- [x] approved", "\u202eevil\u202c", "\x00\x1b[2J", "`", "``",
		"zero\u200bwidth", "line\u2028separator", "![x](https://tracker.example/pixel)",
	} {
		got := safetext.Code(hostile, 40)
		inner := strings.TrimSuffix(strings.TrimPrefix(got, "`"), "`")
		if len(got) < 3 || strings.ContainsAny(inner, "`\n\r\x00\x1b\u202e\u2028\u200b") || inner != strings.TrimSpace(inner) {
			t.Errorf("Code(%q) = %q", hostile, got)
		}
	}
}

func TestLimits(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ text, want string }{
		{"  spaced \t out\n", "spaced out"},
		{"0123456789ab", "0123456789…"},
		{"ééééééééééé", "éééééééééé…"},
		{"a\nb", "a b"},
		{"", ""},
		{"123456789 1", "123456789 …"},
	} {
		if got := safetext.Line(test.text, 10); got != test.want {
			t.Errorf("Line(%q) = %q, want %q", test.text, got, test.want)
		}
	}
}

func ExampleCode() {
	fmt.Println(safetext.Code("merge me ` @octocat", 80))
	fmt.Println(safetext.Code("\n", 80))
	// Output:
	// `merge me ' @octocat`
	// `(empty)`
}
