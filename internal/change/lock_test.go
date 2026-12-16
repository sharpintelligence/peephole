package change_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func npmEntry(slot, name, version string) string {
	return fmt.Sprintf("    %q: {\n      \"version\": %q,\n      \"resolved\": \"https://registry.npmjs.org/%s/-/%s-%s.tgz\",\n      \"integrity\": \"{npm:%s@%s}\"\n    }",
		slot, version, name, name, version, name, version)
}

func npmTree(entries ...string) string {
	root := "    \"\": {\n      \"name\": \"shop\",\n      \"dependencies\": {\n        \"app\": \"^1.0.0\"\n      }\n    }"
	return "{\n  \"lockfileVersion\": 3,\n  \"packages\": {\n" + strings.Join(append([]string{root}, entries...), ",\n") + "\n  }\n}\n"
}

func cargoEntry(name, version string, dependencies ...string) string {
	text := fmt.Sprintf("[[package]]\nname = %q\nversion = %q\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{hex:%s@%s}\"\n", name, version, name, version)
	if len(dependencies) > 0 {
		text += "dependencies = [\n \"" + strings.Join(dependencies, "\",\n \"") + "\",\n]\n"
	}
	return text + "\n"
}

const cargoShop = "[[package]]\nname = \"shop\"\nversion = \"0.1.0\"\ndependencies = [\n \"cache\",\n]\n"

type lockCase struct {
	name    string
	path    string
	before  string
	after   string
	outcome policy.Outcome
	updates []string
}

func lockCases() []lockCase {
	app, appNext := npmEntry("node_modules/app", "app", "1.0.0"), npmEntry("node_modules/app", "app", "1.0.1")
	helperTwo := npmEntry("node_modules/helper", "helper", "2.0.0")
	nestedOne := npmEntry("node_modules/app/node_modules/helper", "helper", "1.0.0")
	elsewhere := npmEntry("node_modules/b/node_modules/helper", "helper", "1.0.0")
	b := npmEntry("node_modules/b", "b", "1.0.0")
	cache := "cache 1.2.3->1.2.4 patch hashes=1"
	return []lockCase{
		{"npm: new transitive package", "package-lock.json", npmTree(app), npmTree(appNext, helperTwo), policy.Merge, []string{"npm app 1.0.0->1.0.1 patch hashes=1", "npm helper ->2.0.0 added hashes=1 indirect"}},
		{"npm: transitive package removed", "package-lock.json", npmTree(app, helperTwo), npmTree(appNext), policy.Merge, []string{"npm app 1.0.0->1.0.1 patch hashes=1"}},
		{"npm: nested copy hides a newer version", "package-lock.json", npmTree(app, b, helperTwo, elsewhere), npmTree(appNext, b, helperTwo, elsewhere, nestedOne), policy.NeedsPerson, []string{"npm app 1.0.0->1.0.1 patch hashes=1", "npm helper 2.0.0->1.0.0 unknown hashes=1 indirect"}},
		{"npm: removing a nested copy exposes an older version", "package-lock.json", npmTree(app, npmEntry("node_modules/helper", "helper", "1.0.0"), npmEntry("node_modules/app/node_modules/helper", "helper", "2.0.0")), npmTree(appNext, npmEntry("node_modules/helper", "helper", "1.0.0")), policy.NeedsPerson, []string{"npm app 1.0.0->1.0.1 patch hashes=1", "npm helper 2.0.0->1.0.0 unknown hashes=1 indirect"}},
		{"npm: versions swap places", "package-lock.json", npmTree(app, helperTwo, nestedOne), npmTree(appNext, npmEntry("node_modules/helper", "helper", "1.0.0"), npmEntry("node_modules/app/node_modules/helper", "helper", "2.0.0")), policy.NeedsPerson, []string{"npm app 1.0.0->1.0.1 patch hashes=1", "npm helper 2.0.0->1.0.0 unknown hashes=1 indirect", "npm helper 1.0.0->2.0.0 major hashes=1 indirect"}},
		{"npm: major transitive update", "package-lock.json", npmTree(app, helperTwo), npmTree(appNext, npmEntry("node_modules/helper", "helper", "3.0.0")), policy.Merge, []string{"npm app 1.0.0->1.0.1 patch hashes=1", "npm helper 2.0.0->3.0.0 major hashes=1 indirect"}},
		{"npm: older lock format", "package-lock.json", strings.Replace(npmTree(app), `"lockfileVersion": 3`, `"lockfileVersion": 2`, 1), strings.Replace(npmTree(appNext), `"lockfileVersion": 3`, `"lockfileVersion": 2`, 1), policy.NeedsPerson, nil},
		{"npm: not JSON", "package-lock.json", npmTree(app), "{", policy.NeedsPerson, nil},
		{"npm: entry that is no object", "package-lock.json", npmTree(app), npmTree(appNext, `    "node_modules/x": 1`), policy.NeedsPerson, []string{"npm app 1.0.0->1.0.1 patch hashes=1"}},
		{"npm: direct dependency added", "package-lock.json", npmTree(app), strings.Replace(npmTree(appNext), `"app": "^1.0.0"`, `"app": "^1.0.0", "evil": "^1.0.0"`, 1), policy.NeedsPerson, []string{"npm app 1.0.0->1.0.1 patch hashes=1"}},
		{"npm: only the range operator changed", "package-lock.json", npmTree(app), strings.Replace(npmTree(appNext), "^1.0.0", ">=1.0.0", 1), policy.NeedsPerson, []string{"npm app 1.0.0->1.0.1 patch hashes=1"}},
		{"npm: package asked for under another name is direct", "package-lock.json", strings.Replace(npmTree(app, helperTwo), "\"app\": \"^1.0.0\"", "\"app\": \"^1.0.0\", \"tool\": \"npm:helper@^2.0.0\"", 1), strings.Replace(npmTree(appNext, npmEntry("node_modules/helper", "helper", "2.0.1")), "\"app\": \"^1.0.0\"", "\"app\": \"^1.0.0\", \"tool\": \"npm:helper@^2.0.0\"", 1), policy.Merge, []string{"npm app 1.0.0->1.0.1 patch hashes=1", "npm helper 2.0.0->2.0.1 patch hashes=1"}},
		{"npm: tarball with a query", "package-lock.json", npmTree(app), strings.Replace(npmTree(appNext), "app-1.0.1.tgz", "app-1.0.1.tgz?x=1", 1), policy.NeedsPerson, nil},

		{"pnpm: importer reference to another package", "pnpm-lock.yaml", pnpmLock, replace(pnpmLock, "version: 1.2.3(react@19.0.0)", "version: helper@3.0.0"), policy.NeedsPerson, nil},
		{"pnpm: tarball source", "pnpm-lock.yaml", pnpmLock, replace(pnpmLock, "{integrity: {npm:helper@3.0.0}}", "{tarball: https://mirror.example/x.tgz}"), policy.NeedsPerson, nil},
		{"pnpm: override added", "pnpm-lock.yaml", pnpmLock, replace(pnpmLock, "importers:", "overrides:\n  helper: 1.0.0\n\nimporters:"), policy.NeedsPerson, nil},
		{"pnpm: older lock format", "pnpm-lock.yaml", replace(pnpmLock, "'9.0'", "'6.0'"), replace(pnpmLock, "'9.0'", "'6.0'", "1.2.3", "1.2.4"), policy.NeedsPerson, nil},
		{
			"pnpm: unchanged package tied to an older version", "pnpm-lock.yaml",
			replace(pnpmLock, "  react@19.0.0:\n    resolution", "  helper@2.0.0:\n    resolution: {integrity: {npm:helper@2.0.0}}\n\n  react@19.0.0:\n    resolution", "  helper@3.0.0: {}", "  helper@2.0.0: {}\n\n  helper@3.0.0: {}"),
			replace(uiBump(pnpmLock), "  react@19.0.0:\n    resolution", "  helper@2.0.0:\n    resolution: {integrity: {npm:helper@2.0.0}}\n\n  react@19.0.0:\n    resolution", "  helper@3.0.0: {}", "  helper@2.0.0: {}\n\n  helper@3.0.0: {}", "helper: 3.0.0", "helper: 2.0.0"),
			policy.NeedsPerson,
			[]string{"npm helper 3.0.0->2.0.0 unknown hashes=1 indirect", "npm ui 1.2.3->1.2.4 patch hashes=1"},
		},
		{"pnpm: catalog", "pnpm-lock.yaml", replace(pnpmLock, "importers:", "catalogs:\n  default:\n    ui:\n      specifier: ^1.2.3\n      version: 1.2.3\n\nimporters:"), uiBump(replace(pnpmLock, "importers:", "catalogs:\n  default:\n    ui:\n      specifier: ^1.2.3\n      version: 1.2.3\n\nimporters:")), policy.Merge, []string{"npm ui 1.2.3->1.2.4 patch hashes=1"}},
		{"pnpm: second document changed", "pnpm-lock.yaml", pnpmTools + strings.TrimPrefix(pnpmLock, "\n"), replace(pnpmTools+strings.TrimPrefix(pnpmLock, "\n"), "12.0.0", "12.0.1"), policy.Merge, []string{"npm pnpm 12.0.0->12.0.1 patch hashes=1"}},
		{"only a comment changed", "pnpm-lock.yaml", pnpmLock, "# approved\n" + pnpmLock, policy.NeedsPerson, nil},
		{"pnpm: snapshot with an unknown field", "pnpm-lock.yaml", pnpmLock, replace(uiBump(pnpmLock), "  helper@3.0.0: {}", "  helper@3.0.0:\n    patched: true"), policy.NeedsPerson, []string{"npm ui 1.2.3->1.2.4 patch hashes=1"}},

		{"yarn: second version removed in favour of the first", "yarn.lock", yarnLock + "\nui@^1.3.0:\n  version \"1.3.0\"\n  resolved \"https://registry.yarnpkg.com/ui/-/ui-1.3.0.tgz\"\n  integrity {npm:ui@1.3.0}\n", yarnLock, policy.NeedsPerson, []string{"npm ui 1.3.0->1.2.3 unknown hashes=2"}},
		{"yarn: alias", "yarn.lock", yarnLock, replace(uiBump(yarnLock), "ui@^1.2.4:", "\"ui@npm:mallory@^1.2.4\":"), policy.NeedsPerson, nil},
		{"yarn: one entry for two packages", "yarn.lock", yarnLock, replace(uiBump(yarnLock), "ui@^1.2.4:", "evil@^1.2.4, ui@^1.2.4:"), policy.NeedsPerson, nil},
		{"yarn: entry for two ranges", "yarn.lock", yarnLock, replace(uiBump(yarnLock), "ui@^1.2.4:", "ui@^1.2.3, ui@^1.2.4:"), policy.Merge, []string{"npm ui 1.2.3->1.2.4 patch hashes=2"}},
		{"yarn: unknown field", "yarn.lock", yarnLock, replace(uiBump(yarnLock), "  dependencies:", "  bin:"), policy.NeedsPerson, nil},

		{"Cargo: unchanged package tied to an older version", "Cargo.lock", cargoLock, replace(cargoLock, "name = \"other\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{hex:other@1.0.0}\"\ndependencies = [\n \"hash 2.0.0\"", "name = \"other\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{hex:other@1.0.0}\"\ndependencies = [\n \"hash 1.0.0\""), policy.NeedsPerson, []string{"crate hash 2.0.0->1.0.0 unknown hashes=1 indirect"}},
		{"Cargo: reference loses its version when it becomes unique", "Cargo.lock", "version = 4\n\n" + cargoEntry("cache", "1.2.3", "hash 2.0.0") + cargoEntry("hash", "1.0.0") + cargoEntry("hash", "2.0.0") + cargoShop, "version = 4\n\n" + cargoEntry("cache", "1.2.4", "hash") + cargoEntry("hash", "2.0.0") + cargoShop, policy.Merge, []string{"crate " + cache, "crate hash 1.0.0->2.0.0 major hashes=1 indirect"}},
		{"Cargo: git source", "Cargo.lock", cargoLock, replace(cargoLock, "version = \"1.2.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"", "version = \"1.2.4\"\nsource = \"git+https://github.com/acme/cache#abc\""), policy.NeedsPerson, nil},
		{"Cargo: local package renamed", "Cargo.lock", cargoLock, replace(cargoLock, "name = \"shop\"", "name = \"shed\""), policy.NeedsPerson, nil},
		{"Cargo: local package gets a version", "Cargo.lock", cargoLock, replace(cargoLock, "version = \"0.1.0\"", "version = \"0.2.0\""), policy.NeedsPerson, nil},
		{"Cargo: not TOML", "Cargo.lock", cargoLock, "= =", policy.NeedsPerson, nil},
		{"Cargo: dependency with its source", "Cargo.lock", cargoLock, replace(cargoLock, " \"other\",", " \"other 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)\","), policy.NeedsPerson, nil},

		{"uv: another index", "uv.lock", uvLock, strings.Replace(replace(uvLock, "1.2.3", "1.2.4"), "https://pypi.org/simple", "https://mirror.example/simple", 1), policy.NeedsPerson, []string{"pypi click 1.2.3->1.2.4 patch hashes=1"}},
		{"uv: file of another package", "uv.lock", uvLock, replace(uvLock, "version = \"1.2.3\"", "version = \"1.2.4\"", "click-1.2.3-py3", "evil-1.2.4-py3"), policy.NeedsPerson, nil},
		{
			"uv: development group", "uv.lock", replace(uvLock, "[package.metadata]", "[package.dev-dependencies]\ntest = [\n    { name = \"base\" },\n]\n\n[package.metadata]", "specifier = \">=1.2.3\" }]", "specifier = \">=1.2.3\" }]\n\n[package.metadata.requires-dev]\ntest = [{ name = \"base\", specifier = \">=2.0.0\" }]"),
			replace(uvLock, "[package.metadata]", "[package.dev-dependencies]\ntest = [\n    { name = \"base\" },\n]\n\n[package.metadata]", "specifier = \">=1.2.3\" }]", "specifier = \">=1.2.3\" }]\n\n[package.metadata.requires-dev]\ntest = [{ name = \"base\", specifier = \">=2.0.1\" }]", "2.0.0", "2.0.1"), policy.Merge,
			[]string{"pypi base 2.0.0->2.0.1 patch hashes=1"},
		},

		{"poetry: new package cannot be proven indirect", "poetry.lock", poetryLock, replace(poetryLock, "1.2.3", "1.2.4", "[metadata]", "[[package]]\nname = \"fresh\"\nversion = \"1.0.0\"\nfiles = [\n    {file = \"fresh-1.0.0.tar.gz\", hash = \"sha256:{hex:fresh@1.0.0}\"},\n]\n\n[metadata]"), policy.NeedsPerson, []string{"pypi click 1.2.3->1.2.4 patch hashes=1", "pypi fresh ->1.0.0 added hashes=1"}},
		{"poetry: package removed that may have been asked for", "poetry.lock", poetryLock, poetryWithoutBase(), policy.NeedsPerson, []string{"pypi click 1.2.3->1.2.4 patch hashes=1"}},
		{"poetry: other source", "poetry.lock", poetryLock, replace(poetryLock, "1.2.3", "1.2.4", "[package.dependencies]", "[package.source]\ntype = \"legacy\"\n\n[package.dependencies]"), policy.NeedsPerson, nil},
		{"requirements: other index", "requirements.txt", requirements, "--index-url https://mirror.example/simple\n" + replace(requirements, "1.2.3", "1.2.4"), policy.NeedsPerson, []string{"pypi click 1.2.3->1.2.4 patch hashes=1"}},
		{"requirements: no hashes", "requirements-dev.in", "click==1.2.3\n", "click==1.2.4 # why\n", policy.NeedsPerson, []string{"pypi click 1.2.3->1.2.4 patch"}},
		{"requirements: unknown option", "requirements.txt", requirements, replace(requirements, "--hash=sha256:{hex:base@2.0.0}", "--config-settings=x"), policy.NeedsPerson, nil},

		{"Go: requirement replaced", "go.mod", goModule, goModule + "\nreplace example.com/web => example.net/evil v1.2.3\n", policy.NeedsPerson, nil},
		{"Go: exclusion in a block", "go.mod", goModule, goModule + "\nexclude (\n\texample.com/web v1.2.4\n)\n", policy.NeedsPerson, nil},
		{"Go: sums alone", "go.sum", goSums, goSums + "example.com/x v1.0.0 {go:example.com/x@v1.0.0}\n", policy.NeedsPerson, []string{"go example.com/x ->v1.0.0 added hashes=1"}},
		{"Go: sum changed", "go.sum", goSums, replace(goSums, "{go:example.com/web@v1.0.0}", "{go:evil}"), policy.NeedsPerson, []string{"go example.com/web v1.0.0->v1.0.0 digest hashes=2"}},
		{"Go: unreadable sum", "go.sum", goSums, goSums + "nonsense\n", policy.NeedsPerson, nil},
	}
}

func poetryWithoutBase() string {
	text := replace(poetryLock, "1.2.3", "1.2.4")
	before, _, _ := strings.Cut(text, "[[package]]\nname = \"base\"")
	_, after, _ := strings.Cut(text, "[metadata]")
	return before + "[metadata]" + after
}

func TestLockFiles(t *testing.T) {
	t.Parallel()

	for _, test := range lockCases() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			decision, result := judge(t, []change.File{edited(test.path, test.before, test.after)})
			var updates []string
			for _, update := range result.Updates {
				updates = append(updates, summarize(update))
			}
			if decision.CodeOutcome != test.outcome || strings.Join(updates, "\n") != strings.Join(test.updates, "\n") {
				t.Errorf("outcome = %s, want %s with %q\n%s", decision.CodeOutcome, test.outcome, test.updates, explain(result))
			}
		})
	}
}

func TestGoModulesTogether(t *testing.T) {
	t.Parallel()

	sums := edited("go.sum", goSums, replace(goSums, "v1.4.0", "v1.4.1")+"example.com/graph v0.9.0/go.mod {go:example.com/graph@v0.9.0/go.mod}\n")
	definition := edited("go.mod", goModule, replace(goModule, "tool v1.4.0", "tool v1.4.1", "require example.com/deep v0.3.0 // indirect", "require example.com/fresh v1.0.0 // indirect"))
	_, result := judge(t, []change.File{definition, sums})
	want := "go example.com/fresh ->v1.0.0 added indirect; go example.com/graph ->v0.9.0 added hashes=1 indirect; go example.com/tool v1.4.0->v1.4.1 patch hashes=2"
	var got []string
	for _, update := range result.Updates {
		got = append(got, summarize(update))
	}
	if strings.Join(got, "; ") != want || len(result.Removed) == 0 {
		t.Errorf("got %s\n%s", strings.Join(got, "; "), explain(result))
	}
}

func TestLocksNeedTheirContent(t *testing.T) {
	t.Parallel()

	for _, path := range []string{"go.mod", "go.sum", "a/uv.lock", "requirements/dev-requirements.txt"} {
		file := edited(path, "a", "b")
		if !change.NeedsContent(file) {
			t.Errorf("%s can be read from its diff", path)
		}
		file.After = nil
		if result := change.Analyze([]change.File{file}); len(result.Incomplete) != 1 {
			t.Errorf("%s without content: %s", path, explain(result))
		}
	}
	if change.NeedsContent(edited("deploy/web.yaml", "a", "b")) {
		t.Error("a manifest was asked for in full")
	}
}

func sameFiles(first, second []source) bool {
	return slices.ContainsFunc(first, func(one source) bool {
		return slices.ContainsFunc(second, func(other source) bool { return one.path == other.path })
	})
}

func TestChangesOfSeveralEcosystemsDoNotExcuseEachOther(t *testing.T) {
	t.Parallel()

	changes := genuineChanges()
	for name, sources := range changes {
		for other, others := range changes {
			if name >= other {
				continue
			}
			combined := files(append(append([]source{}, sources...), others...))
			if decision, result := judge(t, combined); decision.CodeOutcome != policy.Merge && !sameFiles(sources, others) {
				t.Errorf("%s with %s: %+v\n%s", name, other, decision.Reasons, explain(result))
			}
			major := edited("other.yaml", "a:\n"+image("api", "1.0.0"), "a:\n"+image("api", "2.0.0"))
			if decision, result := judge(t, append(combined, major)); decision.CodeOutcome != policy.NeedsPerson {
				t.Errorf("%s with %s hides a major image update\n%s", name, other, explain(result))
			}
		}
	}
}
