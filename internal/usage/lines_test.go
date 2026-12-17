package usage_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/usage"
)

func TestNoLineIsNamedIfOnlyYAMLCountsIt(t *testing.T) {
	t.Parallel()

	for _, character := range []string{"\u2028", "\u2029", "\u0085", "\r"} {
		content := []byte("# a" + character + character + "# b\njobs:\n  a:\n    image: web:1\n    steps:\n      - uses: acme/tools@new\n")
		if got := usage.Keys(content, []int{6}); len(got) != 0 {
			t.Errorf("%q: keys %v", character, got)
		}
		for datasource, name := range map[facts.Datasource]string{facts.GitHubActions: "acme/tools", facts.Container: "web"} {
			if got := usage.Settings("a.yaml", content, facts.Update{Datasource: datasource, Package: name, NewVersion: "1", NewDigest: "new"}); len(got) != 0 {
				t.Errorf("%q: settings of %s %v", character, name, got)
			}
		}
	}
}
