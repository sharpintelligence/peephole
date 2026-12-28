package policy

import (
	"io/fs"
	"os"
	"regexp"
	"testing"
)

func TestEveryCompiledCheckHasARefusalTest(t *testing.T) {
	t.Parallel()

	source, err := os.ReadFile("checks.go")
	if err != nil {
		t.Fatal(err)
	}
	var tests []byte
	for _, name := range []string{"decision_test.go", "datasources_test.go", "failing_test.go"} {
		content, err := fs.ReadFile(os.DirFS("."), name)
		if err != nil {
			t.Fatal(err)
		}
		tests = append(tests, content...)
	}
	declared := regexp.MustCompile(`(?m)^\t(\w+)\s+Code = "`).FindAllSubmatch(source, -1)
	const verdictCodes = 15
	if len(declared) != len(compiledChecks)+verdictCodes {
		t.Errorf("%d codes are declared, %d checks are compiled in", len(declared), len(compiledChecks))
	}
	for _, name := range declared {
		if !regexp.MustCompile(`policy\.` + string(name[1]) + `\b`).Match(tests) {
			t.Errorf("%s has no refusal test", name[1])
		}
	}
	seen := map[Code]bool{}
	for _, check := range compiledChecks {
		if seen[check.code] || check.outcome == Merge {
			t.Errorf("%s is compiled in twice or does not refuse", check.code)
		}
		seen[check.code] = true
	}
}
