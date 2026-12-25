package action_test

import (
	"os"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/action"
)

// TestARunnerComputesEveryListedDefault keeps the list and the workflow
// together: a text gets on the list only with a line that has a hosted runner
// compare its value with the token or with an empty text.
func TestARunnerComputesEveryListedDefault(t *testing.T) {
	t.Parallel()

	const open, end = "${{ ", " }}"
	workflow, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	inner := func(text string) string {
		if !strings.HasPrefix(text, open) || !strings.HasSuffix(text, end) {
			t.Fatalf("%q is not one expression", text)
		}
		return strings.TrimSuffix(strings.TrimPrefix(text, open), end)
	}
	judged := map[string]int{}
	for line := range strings.Lines(string(workflow)) {
		if name, expression, found := strings.Cut(strings.TrimSpace(line), ": "); found && strings.HasPrefix(name, "JUDGED_") {
			judged[expression]++
		}
	}
	if !strings.Contains(string(workflow), `for name in "${!JUDGED_@}"; do`) || !strings.Contains(string(workflow), `[ "${!name}" = true ] || exit 1`) {
		t.Error("no step fails for a result that is not true")
	}
	token := inner(action.TokenDefault)
	if judged[open+token+" != ''"+end] != 1 {
		t.Errorf("no step shows that %s is not empty", token)
	}
	if len(action.TokenOrNothing) == 0 {
		t.Error("no text is listed")
	}
	for _, text := range action.TokenOrNothing {
		if found := judged[open+"("+inner(text)+") == "+token+end] + judged[open+"("+inner(text)+") == ''"+end]; found != 1 {
			t.Errorf("%d lines have a runner compute %s", found, text)
		}
	}
}
