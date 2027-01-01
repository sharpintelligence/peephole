package material_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
)

func TestAllSettingsOfAPackageAreShown(t *testing.T) {
	t.Parallel()

	project := "[project]\nname = 'web'\ndependencies = [\n  'acme-example-glob>=3',\n]\n\n\n\n\n" +
		"[tool.acme_example_glob]\ndepth = 3\nnames = [\n  ['a'],\n  'b',\n]\n\n\n\n\nlinks = false\n\n" +
		"[tool.acme-example-glob.cache]\nsize = 1\n\n\n\n\npreview = true\n\n" +
		"[tool.\"Acme.Example.Glob\"] # quoted\nlast = 1\n\n" +
		"[tool.acme-example-globes]\nother = 1\n\n[build-system]\nrequires = []\n"
	files := map[string]string{
		"pyproject.toml":              project,
		"api/acme-example-glob.toml":  "first = 1\n\n\n\n\n\nsecond = 2\n",
		"web/.acme_example_glob.toml": "third = 3\n",
		"web/other.toml":              "fourth = 4\n",
		"uv.lock":                     "version = 1\n",
	}
	found := collect(t, &fakeGitHub{archive: pack(t, files), files: []change.File{{Path: "uv.lock", Patch: "+x"}}, releases: released("v3.4.1")}, locked(globPackage, "3.4.0", "3.4.1"))
	for path, want := range map[string][]string{
		"pyproject.toml":              {"depth = 3", "  ['a'],", "links = false", "size = 1", "preview = true", "last = 1"},
		"api/acme-example-glob.toml":  {"first = 1", "second = 2"},
		"web/.acme_example_glob.toml": {"third = 3"},
	} {
		shown := shownIn(found.Material, path)
		for _, line := range want {
			if !slices.Contains(shown, line) {
				t.Errorf("%s: %q is not among %q", path, line, shown)
			}
		}
	}
	if shown := shownIn(found.Material, "web/other.toml"); len(shown) > 0 || slices.Contains(shownIn(found.Material, "pyproject.toml"), "requires = []") {
		t.Errorf("shown although it is about something else: %q, %q", shown, shownIn(found.Material, "pyproject.toml"))
	}
	if found.obstacles != "" {
		t.Errorf("obstacles %q", found.obstacles)
	}
}

func TestTooManySettingsOfAPackageAreAGap(t *testing.T) {
	t.Parallel()

	files := map[string]string{"acme-example-glob.toml": strings.Repeat("a = 1\n", 400), "uv.lock": "version = 1\n"}
	found := collect(t, &fakeGitHub{archive: pack(t, files), files: []change.File{{Path: "uv.lock", Patch: "+x"}}, releases: released("v3.4.1")}, locked(globPackage, "3.4.0", "3.4.1"))
	if !strings.Contains(found.obstacles, "more lines that can set up an update than are shown (acme-example-glob.toml)") {
		t.Errorf("obstacles %q", found.obstacles)
	}
}
