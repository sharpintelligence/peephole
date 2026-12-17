package change_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/policy"
)

// TestOnlyKnownDeploymentsQualify lists CI files, known and invented. None of
// them is named in the code that decides: only deployments are.
func TestOnlyKnownDeploymentsQualify(t *testing.T) {
	t.Parallel()

	const pipeline = "steps:\n  - name: test\n    image: registry.example/acme/web:1.2.3@{registry.example/acme/web:1.2.3}\n"
	for _, path := range []string{
		".woodpecker.yaml", ".drone.yaml", "azure-pipelines.yaml", ".cirrus.yml", "cloudbuild.yaml", "ci/.gitlab-ci.yml", "buildspec.yml", ".semaphore/semaphore.yml", "appveyor.yml",
		"tomorrows-ci.yaml", "deploy/web.yaml", "vars/main.yml",
	} {
		if decision, result := judge(t, []change.File{bumped(path, pipeline).file()}); decision.CodeOutcome != policy.NeedsPerson || len(result.Updates) != 0 {
			t.Errorf("%s: outcome = %s\n%s", path, decision.CodeOutcome, explain(result))
		}
	}
	for _, texts := range [][2]string{{"- a", "- b"}, {"a", "b"}, {"# a", "# b"}, {"---\n---\n", "---\n---\n\n"}, {"---\na: 1\n---\n", "---\na: 2\n---\n"}, {"- 1\n- 2\n- 3", "- 1\n- 2\n- 4"}} {
		if decision, result := judge(t, []change.File{edited("play.yml", texts[0], texts[1])}); decision.CodeOutcome != policy.NeedsPerson {
			t.Errorf("%q: outcome = %s\n%s", texts[0], decision.CodeOutcome, explain(result))
		}
	}
	for _, header := range []string{
		"apiVersion: tekton.dev/v1\nkind: Task\n", "apiVersion: argoproj.io/v1alpha1\nkind: Workflow\n", "apiVersion: example.com/v1\nkind: Deployment\n", "kind: Deployment\n", "apiVersion: apps/v1\n",
	} {
		if decision, result := judge(t, []change.File{bumped("deploy/web.yaml", header+pipeline).file()}); decision.CodeOutcome != policy.NeedsPerson {
			t.Errorf("%s: outcome = %s\n%s", header, decision.CodeOutcome, explain(result))
		}
	}
}
