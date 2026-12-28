package change_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
)

func TestALineThatOnlyNamesAnActionSaysNothingElse(t *testing.T) {
	t.Parallel()

	const action = "acme/tools@0123456789012345678901234567890123456789"
	for line, want := range map[string]bool{
		"- uses: " + action + " # v1.2.4": true, "  uses: " + action: true, "- {name: tools, uses: " + action + "}": true,
		"- uses: " + action + " # keeps its cache in Postgres": false, "- {uses: " + action + ", with: {store: postgres}}": false, "with: {store: postgres}": false,
	} {
		if got := change.OnlyPins(line); got != want {
			t.Errorf("%q: only pins = %t, want %t", line, got, want)
		}
	}
}

func TestWhatEveryStepHasSaysNothing(t *testing.T) {
	t.Parallel()

	for line, want := range map[string]bool{
		"- name: Setup": true, "  id: tools": true, "- {name: Setup, id: postgres}": true, "with:": true, "env:": true, "uses:": true, "- name: Setup # v1.2.4": true,
		"- uses: acme/tools@0123456789012345678901234567890123456789 # v1.2.4": true, "": true,
		"- name: Setup # with Postgres": false, "store: postgres": false, "with: {store: postgres}": false, "- {name: Setup, run: make}": false, "runs-on: ubuntu-latest": false, "name: [a]": false, "- make": false, "a: [": false,
	} {
		if got := change.SaysNothing(".github/workflows/ci.yml", line); got != want {
			t.Errorf("%q: says nothing = %t, want %t", line, got, want)
		}
	}
	for line, want := range map[string]bool{
		"tool-version: v1.2.4": true, "          cosign-release: 'v3.1.7'": true, "version: 2026.12.17 # v2026.12.17": true, "with: {version: 1.2.4}": false,
		"version: 1.2.4 # the last one that reads the old store": false, "version: latest": false, "store-version: postgres-18.6": false, "version: [1.2.4]": false, "version: 5": false,
		"{tool-version: v1.2.4, store: postgres}": false,
	} {
		if got := change.SaysNothing(".github/workflows/ci.yml", line); got != want {
			t.Errorf("%q: says nothing = %t, want %t", line, got, want)
		}
	}
	if change.SaysNothing("deploy/values.yaml", "version: 1.2.4") {
		t.Error("a version in a file that is no workflow says nothing")
	}
	for line, want := range map[string]bool{"- name: postgres": false, "env:": false, "image: web:1.2.4": true} {
		if got := change.SaysNothing("deploy/web.yaml", line); got != want {
			t.Errorf("%q in a workload: says nothing = %t, want %t", line, got, want)
		}
	}
}

func TestALineThatOnlyNamesAModuleSaysNothing(t *testing.T) {
	t.Parallel()

	const hash = "h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	tests := []struct {
		path, line string
		want       bool
	}{
		{"go.mod", "\tgithub.com/acme/lib v1.2.5", true},
		{"go.mod", "\tgithub.com/acme/lib v1.2.5 // indirect", true},
		{"go.mod", "require github.com/acme/lib v1.2.5", true},
		{"go.mod", "require (", true},
		{"go.mod", "replace github.com/acme/lib => ../lib", true},
		{"go.mod", "go 1.26", true},
		{"tools/go.mod", "tool github.com/acme/lib/cmd/gen", true},
		{"go.sum", "github.com/acme/lib v1.2.5 " + hash, true},
		{"tools/go.sum", "github.com/acme/lib v1.2.5/go.mod " + hash, true},
		{"go.work", "use ./tools", true},
		{"go.work.sum", "github.com/acme/lib v1.2.5 " + hash, true},
		{"vendor/modules.txt", "# github.com/acme/lib v1.2.5", true},
		{"tools/vendor/modules.txt", "github.com/acme/lib/store", true},
		{"main.go", "\t\"github.com/acme/lib\"", true},
		{"main.go", "import \"github.com/acme/lib\"", true},
		{"main.go", "import lib \"github.com/acme/lib/v2\"", true},
		{"main.go", "\t_ \"github.com/acme/lib/postgres\"", true},
		{"main.go", "\t. \"github.com/acme/lib\"", true},
		{"main.go", "\tlib \"github.com/acme/lib\" // the store", true},
		{"main.go", "\t\"github.com/acme/lib\" /* the store */", true},
		{"main.go", "import `github.com/acme/lib`;", true},
		{"main.go", "import (", true},
		{"main.go", "import ( // everything", true},
		{"main.go", "", true},
		{"main.go", "\tstore := lib.Open(\"postgres\")", false},
		{"main.go", "\tlib.Open(\"github.com/acme/lib\")", false},
		{"main.go", "const store = \"postgres\"", false},
		{"main.go", "\t\"postgres\",", false},
		{"main.go", "// the store is Postgres", false},
		{"main.go", "import lib", false},
		{"docs/go.mod.md", "github.com/acme/lib v1.2.5 keeps its data in Postgres", false},
		{"docs/modules.txt", "github.com/acme/lib keeps its data in Postgres", false},
		{"deploy/web.yaml", "\t\"github.com/acme/lib\": postgres", false},
		{"README.md", "import \"github.com/acme/lib\"", false},
		{"Makefile", "\tgo install github.com/acme/lib/cmd/gen@v1.2.5", false},
	}
	for _, test := range tests {
		if got := change.SaysNothing(test.path, test.line); got != test.want {
			t.Errorf("%s %q: says nothing = %t, want %t", test.path, test.line, got, test.want)
		}
	}
}

func TestALineThatOnlyGivesAToolAVersionSaysNothing(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		path, line string
		want       bool
	}{
		{"mise.toml", `quill = "1.2.4"`, true},
		{"tools/mise.toml", `  "aqua:acme/quill" = 'v1.2.4'`, true},
		{"mise.toml", "[tools]", true},
		{"mise.toml", "[env]", true},
		{"mise.toml", `POSTGRES_MAJOR = "16"`, true},
		{"mise.toml", `STORAGE_BACKEND = "s3"`, false},
		{"mise.toml", "", true},
		{"mise.toml", `quill = "1.2.4" # we do not use its server`, false},
		{"mise.toml", `run = "quill --offline"`, false},
		{"mise.toml", `quill = {version = "1.2.4", exe = "q"}`, false},
		{"mise.lock", `url = "https://github.com/acme/quill/releases/download/v1.2.4/quill.tar.gz"`, true},
		{"settings.toml", `quill = "1.2.4"`, false},
	} {
		if got := change.SaysNothing(test.path, test.line); got != test.want {
			t.Errorf("%s: %q says nothing: %t", test.path, test.line, got)
		}
	}
}

func TestALineThatOnlyNamesAPackageSaysNothing(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		path, line string
		want       bool
	}{
		{"uv.lock", `name = "acme-example-glob"`, true},
		{"services/api/uv.lock", `    { name = "acme-example-glob", extra = ["postgres"] },`, true},
		{"pyproject.toml", `dependencies = ["acme-example-glob[postgres]"]`, true},
		{"requirements.txt", "acme-example-glob==3.4.1 # with Postgres", true},
		{"requirements-dev.in", "acme-example-glob", true},
		{"constraints.txt", "acme-example-glob<4", true},
		{"dev-requirements.txt", "acme-example-glob[postgres]==3.4.1", true},
		{"services/api/Requirements_dev.txt", "acme-example-glob[postgres]", true},
		{"requirements/base.txt", "acme-example-glob[postgres]==3.4.1", true},
		{"services/requirements/linux/base.in", "acme-example-glob[postgres]", true},
		{"build-constraints.txt", "acme-example-glob<4", true},
		{"main.py", "import acme_example_glob", true},
		{"main.py", "import acme_example_glob as glob, os", true},
		{"main.py", "    from acme_example_glob import postgres  # the store", true},
		{"main.py", "from acme_example_glob import (", true},
		{"main.py", "from acme_example_glob import(postgres)", true},
		{"main.py", "from acme_example_glob import *", true},
		{"main.py", "    postgres as store,  # the store", true},
		{"main.py", "    postgres, sqlite,", true},
		{"main.py", "    postgres)", true},
		{"main.py", "    postgres as store, sqlite)  # the stores", true},
		{"main.py", `from acme_example_glob \`, true},
		{"main.py", `    postgres, \`, true},
		{"glob.pyi", "from acme_example_glob import postgres", true},
		{"main.py", "", true},
		{"main.py", `store = glob.open("postgres")`, false},
		{"main.py", `glob("acme_example_glob")`, false},
		{"main.py", "# from July on the store is Postgres", false},
		{"main.py", "imported = True", false},
		{"main.py", "store, other = stores()", false},
		{"main.py", "    kind=postgres)", false},
		{"main.py", `    "postgres", "sqlite")`, false},
		{"glob.pyi", "store: Postgres", false},
		{"notes/requirement.txt", "the store is Postgres", false},
		{"my-requirements/notes.txt", "the store is Postgres", false},
		{"README.md", "import acme_example_glob", false},
		{"docs/requirements.md", "acme-example-glob keeps its data in Postgres", false},
		{"deploy/requirements.yaml", "store: postgres", false},
	} {
		if got := change.SaysNothing(test.path, test.line); got != test.want {
			t.Errorf("%s %q: says nothing = %t, want %t", test.path, test.line, got, test.want)
		}
	}
}
