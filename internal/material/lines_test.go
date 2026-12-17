package material_test

import (
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
)

var otherBreaks = map[string]string{"line separator": "\u2028", "paragraph separator": "\u2029", "next line": "\u0085", "lone carriage return": "\r"}

// TestFilesWithOtherLineBreaksAreAGap has characters that only YAML counts as
// line breaks, in a workflow and in a workload, changed or only mentioned.
func TestFilesWithOtherLineBreaksAreAGap(t *testing.T) {
	t.Parallel()

	const workflow = ".github/workflows/ci.yml"
	for name, character := range otherBreaks {
		three := strings.Repeat(character, 3)
		for place, text := range map[string]string{
			"comment": "# a" + three + "# b\njobs:\n  a:\n    steps:\n      - uses: acme/tools/setup@new # v1.2.5\n      - run: last\n",
			"name":    "jobs:\n  a:\n    steps:\n      - name: 'a" + three + "b'\n        uses: acme/tools/setup@new # v1.2.5\n      - run: last\n",
			"script":  "jobs:\n  a:\n    steps:\n      - uses: acme/tools/setup@new # v1.2.5\n      - run: |\n          a" + three + "          b\n      - run: last\n",
		} {
			for _, changed := range []bool{true, false} {
				gitHub, update := publisher(t, map[string]string{workflow: text}), tools()
				if changed {
					gitHub.files, update.Files = []change.File{{Path: workflow, Patch: "+x"}}, []string{workflow}
				}
				if found := collect(t, gitHub, update); !strings.Contains(found.obstacles, "counts lines in another way ("+workflow+")") {
					t.Errorf("%s in a %s, changed %t: obstacles %q", name, place, changed, found.obstacles)
				}
			}
		}
		gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{"deploy.yaml": "a: 'x" + three + "y'\nimage: ghcr.io/acme/operator:1.2.5\nargs: [a]\n"})})
		gitHub.files, update.Files = []change.File{{Path: "deploy.yaml", Patch: "+x"}}, []string{"deploy.yaml"}
		if found := collect(t, gitHub, update); !strings.Contains(found.obstacles, "counts lines in another way (deploy.yaml)") {
			t.Errorf("%s in a workload: obstacles %q", name, found.obstacles)
		}
		gitHub, update = operator(&fakeGitHub{archive: pack(t, map[string]string{"old.yaml": "a: 'x" + three + "y'\nimage:\n  repository: ghcr.io/acme/operator\n  tag: 1.2.4\n"})})
		if found := collect(t, gitHub, update); !strings.Contains(found.obstacles, "old.yaml still has the old version") {
			t.Errorf("%s beside an old pin: obstacles %q", name, found.obstacles)
		}
	}
	gitHub := publisher(t, map[string]string{"notes.txt": "acme/tools/setup\u2028b"})
	if found := collect(t, gitHub, tools()); found.obstacles != "" {
		t.Errorf("a text file: obstacles %q", found.obstacles)
	}
}

func TestLongWorkflowsTakeNoLongTime(t *testing.T) {
	t.Parallel()

	const path, count = ".github/workflows/ci.yml", 10_000
	const step = "      - uses: acme/tools/setup@new # v1.2.5\n"
	for name, text := range map[string]string{
		"steps": strings.Repeat("      - run: make # 1\n", count), "a list in brackets": "      - with: [\n" + strings.Repeat("          1.2,\n", count) + "          ]\n",
	} {
		gitHub, update := publisher(t, map[string]string{path: "jobs:\n  a:\n    steps:\n" + text + step}), tools()
		gitHub.files, update.Files = []change.File{{Path: path, Patch: "+x"}}, []string{path}
		began := time.Now()
		found := collect(t, gitHub, update)
		if spent := time.Since(began); spent > 30*time.Second || !strings.Contains(found.obstacles, "on more lines than are shown") {
			t.Errorf("%s: %s, obstacles %q", name, spent, found.obstacles)
		}
	}
}
