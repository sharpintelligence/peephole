package policy

import (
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
	tests, err := os.ReadFile("decision_test.go")
	if err != nil {
		t.Fatal(err)
	}
	declared := regexp.MustCompile(`(?m)^\t(\w+)\s+Code = "`).FindAllSubmatch(source, -1)
	const verdictCodes = 10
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
