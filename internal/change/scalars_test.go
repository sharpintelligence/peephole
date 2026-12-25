package change_test

import (
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
)

func TestScalarsAreReadAsAParserReadsThem(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		path, text string
		want       []string
	}{
		"plain and quoted":      {"v.yaml", "a: 1.2.4\nb: '1.2.5'\n", []string{"a", "1.2.4", "b", "1.2.5"}},
		"escapes":               {"v.yml", `"\x61": "1\x2e2\u002e4"`, []string{"a", "1.2.4"}},
		"line continuation":     {"v.yaml", "a: \"1.2\\\n  .4\"\n", []string{"a", "1.2.4"}},
		"backslash in a block":  {"v.yaml", "a: |-\n  1\\x2e2\n", []string{"a", `1\x2e2`}},
		"list, alias, document": {"v.yaml", "a: [&x b, *x]\n---\nc\n", []string{"a", "b", "c"}},
		"up to what is broken":  {"v.yaml", "a: b\n---\nc: [\n", []string{"a", "b"}},
		"not YAML":              {"v.txt", "a: b", nil},
	} {
		if got := change.Scalars(test.path, []byte(test.text)); !slices.Equal(got, test.want) {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}
