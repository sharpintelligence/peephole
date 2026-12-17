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

func TestLinkOnlyPointsAtWebAddresses(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ text, address, want string }{
		{"a#1", "https://github.example/a/pull/1", "[`a#1`](https://github.example/a/pull/1)"},
		{"a", "http://github.example/a", "[`a`](http://github.example/a)"},
		{"a", "https://x.example/a(b)", "[`a`](https://x.example/a%28b%29)"},
		{"a", "https://x.example/a?q=[1]&r=<2>", "[`a`](https://x.example/a?q=%5B1%5D&r=%3C2%3E)"},
		{"a", "https://x.example/a`b", "[`a`](https://x.example/a%60b)"},
		{"a", "javascript:alert(1)", "`a`"},
		{"a", "https://user:pass@x.example/", "`a`"},
		{"a", "https://x.example/a b", "`a`"},
		{"a", "https://x.example/a\nb", "`a`"},
		{"a", "/relative", "`a`"},
		{"a", "", "`a`"},
		{"a", "https://x.example/" + strings.Repeat("a", 600), "`a`"},
		{"a", "https://%zz", "`a`"},
		{"`](http://evil.example) @all", "https://x.example/", "[`'](http://evil.example) @all`](https://x.example/)"},
	} {
		if got := safetext.Link(test.text, test.address, 40); got != test.want {
			t.Errorf("Link(%q, %q) = %q, want %q", test.text, test.address, got, test.want)
		}
	}
}
