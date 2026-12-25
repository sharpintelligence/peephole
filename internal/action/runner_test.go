package action_test

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/action"
)

const judgingScript = `for name in "${!JUDGED_@}"; do
  echo "$name: ${!name}"
  [ "${!name}" = true ] || exit 1
done
`

func judgedByARunner(workflow []byte) (map[string]int, error) {
	var file struct {
		Jobs map[string]map[string]yaml.Node `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(workflow, &file); err != nil {
		return nil, err
	}
	var judged map[string]int
	for name, job := range file.Jobs {
		var steps []map[string]yaml.Node
		if node, found := job["steps"]; found {
			if err := node.Decode(&steps); err != nil {
				return nil, fmt.Errorf("job %s: %w", name, err)
			}
		}
		for _, step := range steps {
			var env map[string]string
			if node, found := step["env"]; found {
				if err := node.Decode(&env); err != nil {
					return nil, fmt.Errorf("job %s: %w", name, err)
				}
			}
			hasJudged := slices.ContainsFunc(slices.Collect(maps.Keys(env)), func(key string) bool { return strings.HasPrefix(key, "JUDGED_") })
			run := step["run"]
			if !hasJudged && !strings.Contains(run.Value, "JUDGED_") {
				continue
			}
			if judged != nil {
				return nil, errors.New("more than one step has to do with JUDGED_")
			}
			if keys := slices.Sorted(maps.Keys(step)); !slices.Equal(keys, []string{"env", "name", "run"}) {
				return nil, fmt.Errorf("the step has %v, want env, name and run", keys)
			}
			if run.Value != judgingScript {
				return nil, fmt.Errorf("the step runs %q", run.Value)
			}
			if keys := slices.Sorted(maps.Keys(job)); !slices.Equal(keys, []string{"env", "runs-on", "steps"}) {
				return nil, fmt.Errorf("job %s has %v, want env, runs-on and steps", name, keys)
			}
			judged = map[string]int{}
			for key, expression := range env {
				if !strings.HasPrefix(key, "JUDGED_") {
					return nil, fmt.Errorf("the step sets %s", key)
				}
				judged[expression]++
			}
		}
	}
	if judged == nil {
		return nil, errors.New("no step fails for a result that is not true")
	}
	return judged, nil
}

// TestARunnerComputesEveryListedDefault keeps the list and the workflow
// together: a text gets on the list only with a line that has a hosted runner
// compare its value with the token or with an empty text, in the one step that
// fails for a result that is not true.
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
	judged, err := judgedByARunner(workflow)
	if err != nil {
		t.Fatal(err)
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

func TestAStepThatMayNotJudgeIsRefused(t *testing.T) {
	t.Parallel()

	const (
		step     = "      - name: Have the runner compute the defaults that count as the token or nothing\n"
		line     = "          JUDGED_ELSEWHERE_IS_NOTHING: ${{ (github.server_url != 'https://github.com' && github.token || '') == '' }}\n"
		job      = "  go-test:\n    runs-on: ubuntu-latest\n"
		postgres = "      - name: Start Postgres\n"
		loop     = "            [ \"${!name}\" = true ] || exit 1\n"
	)
	workflow, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	if judged, err := judgedByARunner([]byte("jobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: \"true\"\n")); err == nil {
		t.Errorf("judged %v without a step", judged)
	}
	for name, test := range map[string]struct{ old, new string }{
		"a condition on the step":      {step, step + "        if: github.event_name == 'push'\n"},
		"a step that may fail":         {step, step + "        continue-on-error: true\n"},
		"another shell":                {step, step + "        shell: sh\n"},
		"a condition on the job":       {job, job + "    if: github.event_name == 'push'\n"},
		"a job that may fail":          {job, job + "    continue-on-error: true\n"},
		"a job that waits for another": {job, job + "    needs: lint\n"},
		"a line in another step":       {postgres, "      - name: Elsewhere\n        env:\n" + line + "        run: \"true\"\n" + postgres},
		"a result that does not count": {loop, "            [ \"${!name}\" = true ] || true\n"},
		"a script that ends before":    {"        run: |\n          for name in", "        run: |\n          exit 0\n          for name in"},
		"a second loop":                {step, "      - run: for name in \"${!JUDGED_@}\"; do true; done\n" + step},
		"another variable in the step": {line, line + "          OTHER: value\n"},
		"a step without the loop":      {"        run: |\n          for name in \"${!JUDGED_@}\"; do\n            echo \"$name: ${!name}\"\n" + loop + "          done\n", "        run: \"true\"\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if strings.Count(string(workflow), test.old) != 1 {
				t.Fatalf("the workflow has not exactly one %q", test.old)
			}
			if judged, err := judgedByARunner([]byte(strings.Replace(string(workflow), test.old, test.new, 1))); err == nil {
				t.Errorf("judged %v", judged)
			}
		})
	}
}
