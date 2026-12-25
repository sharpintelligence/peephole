package gomodule_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/gomodule"
)

func (p project) with(edit func(files *gomodule.Files)) project {
	p.files = gomodule.Files{Module: slices.Clone(p.files.Module), Checksums: slices.Clone(p.files.Checksums)}
	edit(&p.files)
	return p
}

func inModule(old, next string) func(*gomodule.Files) {
	return func(files *gomodule.Files) {
		files.Module = []byte(strings.Replace(string(files.Module), old, next, 1))
	}
}

func inSums(old, next string) func(*gomodule.Files) {
	return func(files *gomodule.Files) {
		files.Checksums = []byte(strings.Replace(string(files.Checksums), old, next, 1))
	}
}

func appended(module, sums string) func(*gomodule.Files) {
	return func(files *gomodule.Files) {
		files.Module = append(files.Module, module...)
		files.Checksums = append(files.Checksums, sums...)
	}
}

func all(edits ...func(*gomodule.Files)) func(*gomodule.Files) {
	return func(files *gomodule.Files) {
		for _, edit := range edits {
			edit(files)
		}
	}
}

func sums(t *testing.T, version string) string {
	t.Helper()
	subject := parseVersion(version)
	lines, err := made(t).sumLines(subject.Path, subject.Version)
	if err != nil {
		t.Fatal(err)
	}
	return string(lines)
}

func contentLine(t *testing.T, version string) string {
	t.Helper()
	first, _, _ := strings.Cut(sums(t, version), "\n")
	return first + "\n"
}

func moduleLine(t *testing.T, version string) string {
	t.Helper()
	_, second, _ := strings.Cut(sums(t, version), "\n")
	return second
}

// TestHiddenChanges adds something to a genuine update. The go command
// accepts those marked with builds, so nothing else would notice them.
func TestHiddenChanges(t *testing.T) {
	t.Parallel()

	start := []string{"example.com/tool v1.2.0", "example.com/web v1.2.3", "example.com/old v1.0.0"}
	before := newProject(t, start...)
	genuine := before.settle(t, "example.com/tool v1.3.0")
	foreign := made(t).sums[parseVersion("example.com/extra v1.0.0")]

	tests := []struct {
		name   string
		edit   func(*gomodule.Files)
		want   string
		builds bool
	}{
		{"downgrade next to the update", all(inModule("web v1.2.3", "web v1.0.0"), appended("", sums(t, "example.com/web v1.0.0"))), "web v1.2.3->v1.0.0 unknown", true},
		{"indirect requirement raised without its sums", inModule("deep v0.1.0", "deep v0.3.0"), "go.sum has no hash of the go.mod file of example.com/deep@v0.3.0", false},
		{"direct requirement gone", inModule("\texample.com/web v1.2.3\n", ""), "no longer requires example.com/web", false},
		{"indirect requirement that is still needed gone", inModule("\texample.com/helper v1.1.0 // indirect\n", ""), "no longer requires example.com/helper v1.0.0, but other modules still need v1.1.0", false},
		{"direct requirement marked indirect", inModule("web v1.2.3", "web v1.2.3 // indirect"), "differs in more than versions", true},
		{"indirect requirement marked direct", inModule("helper v1.1.0 // indirect", "helper v1.1.0"), "differs in more than versions", true},
		{"module required twice", appended("\nrequire example.com/web v1.2.3\n", ""), "requires example.com/web twice", true},
		{"module required twice, higher", appended("\nrequire example.com/web v1.3.0\n", sums(t, "example.com/web v1.3.0")), "requires example.com/web twice", false},
		{"replaced by another module", appended("\nreplace example.com/web => example.com/extra v1.0.0\n", sums(t, "example.com/extra v1.0.0")), "replaces or excludes", true},
		{"replaced by another version", appended("\nreplace example.com/web => example.com/web v1.0.0\n", sums(t, "example.com/web v1.0.0")), "replaces or excludes", true},
		{"replaced by a directory", appended("\nreplace example.com/web v1.2.3 => ./elsewhere\n", ""), "replaces or excludes", false},
		{"version excluded", appended("\nexclude example.com/web v1.3.0\n", ""), "replaces or excludes", true},
		{"version retracted", appended("\nretract v1.0.0\n", ""), "changes more than required versions", true},
		{"other toolchain", inModule("go 1.21\n", "go 1.21\n\ntoolchain go1.22.0\n"), "changes more than required versions", true},
		{"higher Go version", inModule("go 1.21\n", "go 1.22\n"), "changes more than required versions", true},
		{"Go version without full requirements", inModule("go 1.21\n", "go 1.16\n"), "before 1.17", false},
		{"no Go version", inModule("go 1.21\n", ""), "before 1.17", false},
		{"debug setting", appended("\ngodebug panicnil=1\n", ""), "changes more than required versions", true},
		{"tool", appended("\ntool example.com/web\n", ""), "changes more than required versions", true},
		{"ignored directory", appended("\nignore ./internal\n", ""), "changes more than required versions", true},
		{"tool in a block", appended("\ntool (\n\texample.com/web\n)\n", ""), "changes more than required versions", true},
		{"unknown statement", appended("\nsurprise example.com/web\n", ""), "cannot be read", false},
		{"other module name", inModule("module example.com/app", "module example.com/other"), "changes more than required versions", true},
		{"no module name", inModule("module example.com/app", ""), "does not name its module", false},
		{"comment", appended("\n// approved by security\n", ""), "differs in more than versions", true},
		{"comment on an updated line", inModule("tool v1.3.0", "tool v1.3.0 // safe"), "differs in more than versions", true},
		{"deprecation notice", inModule("module example.com/app", "// Deprecated: moved\nmodule example.com/app"), "differs in more than versions", true},
		{"another layout", inModule("\texample.com/web", "\t\texample.com/web"), "differs in more than versions", true},
		{"order of the requirements", inModule("\texample.com/tool v1.3.0\n\texample.com/web v1.2.3\n", "\texample.com/web v1.2.3\n\texample.com/tool v1.3.0\n"), "differs in more than versions", true},
		{"short version", inModule("tool v1.3.0", "tool v1.3"), "does not write the version of example.com/tool in full", false},
		{"quoted version", inModule("tool v1.3.0", "tool \"v1.3.0\""), "does not write the version of example.com/tool in full", true},
		{"branch as version", inModule("tool v1.3.0", "tool main"), "cannot be read", false},
		{"new requirement", appended("\nrequire example.com/extra v1.0.0\n", sums(t, "example.com/extra v1.0.0")), "requires example.com/extra, which is new", true},
		{"version the others need more of", all(inModule("helper v1.1.0", "helper v1.0.0"), appended("", sums(t, "example.com/helper v1.0.0"))), "other modules raise it to v1.1.0", false},
		{"indirect version nobody asked for", all(inModule("helper v1.1.0", "helper v1.2.0"), inSums(sums(t, "example.com/helper v1.1.0"), sums(t, "example.com/helper v1.2.0"))), "helper v1.0.0->v1.2.0 minor", true},
		{"second hash for an updated version", appended("", strings.Replace(contentLine(t, "example.com/tool v1.3.0"), "h1:", "h1:AAAA", 1)), "not a checksum", true},
		{"second valid hash for an updated version", appended("", "example.com/tool v1.3.0 "+foreign.Content+"\n"), "lists example.com/tool v1.3.0 twice", true},
		{"hash of other content", inSums(contentLine(t, "example.com/tool v1.3.0"), "example.com/tool v1.3.0 "+foreign.Content+"\n"), "another hash for example.com/tool@v1.3.0 than the checksum database", false},
		{"changed hash of a module that stays", inSums(contentLine(t, "example.com/web v1.2.3"), "example.com/web v1.2.3 "+foreign.Content+"\n"), "changes the hash of example.com/web@v1.2.3", false},
		{"changed hash of a go.mod file that stays", inSums(moduleLine(t, "example.com/web v1.2.3"), "example.com/web v1.2.3/go.mod "+foreign.ModuleFile+"\n"), "is not the one go.sum names", false},
		{"hash of a version nobody uses", appended("", sums(t, "example.com/web v1.0.0")), "gains example.com/web@v1.0.0, which the build does not use", true},
		{"content hash of a version nobody uses", appended("", contentLine(t, "example.com/web v1.0.0")), "gains example.com/web@v1.0.0, which the build does not use", true},
		{"go.mod hash of a version nobody uses", appended("", moduleLine(t, "example.com/web v1.0.0")), "gains example.com/web@v1.0.0, which the build does not use", true},
		{"hash of a module nobody uses", appended("", sums(t, "example.com/extra v1.0.0")), "gains example.com/extra@v1.0.0, which the build does not use", true},
		{"content hash of a used module gone", inSums(contentLine(t, "example.com/web v1.2.3"), ""), "no hash of the content of example.com/web@v1.2.3", false},
		{"go.mod hash of a used module gone", inSums(moduleLine(t, "example.com/web v1.2.3"), ""), "no hash of the go.mod file of example.com/web@v1.2.3", false},
		{"content hash of the update missing", inSums(contentLine(t, "example.com/tool v1.3.0"), ""), "no hash of the content of example.com/tool@v1.3.0", false},
		{"unknown kind of hash", appended("", "example.com/tool v1.3.0 h2:"+strings.TrimPrefix(foreign.Content, "h1:")+"\n"), "not a checksum", true},
		{"no kind of hash", inSums(contentLine(t, "example.com/web v1.2.3"), strings.Replace(contentLine(t, "example.com/web v1.2.3"), "h1:", "", 1)), "not a checksum", false},
		{"more words on a line", inSums(contentLine(t, "example.com/web v1.2.3"), strings.TrimSuffix(contentLine(t, "example.com/web v1.2.3"), "\n")+" # fine\n"), "not a checksum", false},
		{"empty line in go.sum", appended("", "\n"), "not a checksum", true},
		{"version that is not one", appended("", "example.com/web latest "+foreign.Content+"\n"), "not a checksum", true},
		{"no line break at the end", func(files *gomodule.Files) { files.Checksums = files.Checksums[:len(files.Checksums)-1] }, "does not end with a line break", true},
		{"Windows line breaks in go.mod", func(files *gomodule.Files) {
			files.Module = []byte(strings.ReplaceAll(string(files.Module), "\n", "\r\n"))
		}, "differs in more than versions", true},
		{"update that needs a newer Go", all(inModule("tool v1.3.0", "tool v1.5.0"), inSums(sums(t, "example.com/tool v1.3.0"), sums(t, "example.com/tool v1.5.0"))), "needs Go 1.99", false},
	}
	world := newInternet(t, nil)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			after := genuine.with(test.edit)
			result, err := world.client().Analyze(t.Context(), before.change(after))
			if err != nil {
				t.Fatal(err)
			}
			found := strings.Join(append(summary(result), result.Problems...), "\n")
			if !strings.Contains(found, test.want) {
				t.Errorf("found %q, want %q", found, test.want)
			}
			recorded := strings.HasSuffix(test.want, "minor")
			if approvable(result) != recorded {
				t.Errorf("approvable = %v: %q", approvable(result), found)
			}
			_, err = after.judge(t)
			if (err == nil) != test.builds {
				t.Errorf("the go command says %v, the test expects builds = %v", err, test.builds)
			}
			if recorded {
				mustAgree(t, before.mustBuild(t), after, result)
			}
		})
	}
}

// TestRemovedRequirementOfAnOldModule repeats the finding of an earlier
// review: without its indirect requirement the module falls back to the
// version its users ask for.
func TestRemovedRequirementOfAnOldModule(t *testing.T) {
	t.Parallel()

	for goVersion, works := range map[string]bool{"1.16": true, "1.21": false} {
		raised := newProjectFor(t, goVersion, "example.com/old v1.0.0", "example.com/legacy v2.0.0+incompatible").settle(t, "example.com/deep v0.3.0")
		lowered := raised.settle(t, "example.com/legacy v2.1.0+incompatible").with(all(
			inModule("\texample.com/deep v0.3.0 // indirect\n", ""), inSums(sums(t, "example.com/deep v0.3.0"), ""), appended("", contentLine(t, "example.com/deep v0.1.0")),
		))
		result, err := newInternet(t, nil).client().Analyze(t.Context(), raised.change(lowered))
		if err != nil {
			t.Fatal(err)
		}
		if found := strings.Join(result.Problems, "\n"); !strings.Contains(found, "before 1.17") && !strings.Contains(found, "no longer requires example.com/deep v0.3.0, but other modules still need v0.1.0") {
			t.Errorf("go %s: accepted %v, problems %q", goVersion, approvable(result), found)
		}
		selected, err := lowered.judge(t)
		if (err == nil && selected["example.com/deep"] == "v0.1.0") != works {
			t.Errorf("go %s: the go command selects %v, error %v", goVersion, selected, err)
		}
	}
}

// TestCodeThatEntersTheBuild adds the content hash of a module whose code the
// go command refused to use until then.
func TestCodeThatEntersTheBuild(t *testing.T) {
	t.Parallel()

	before := newProject(t, "example.com/hint v1.0.0", "example.com/web v1.2.3")
	for update, entering := range map[string]string{"example.com/hint v1.1.0": "helper v1.1.0", "example.com/web v1.3.0": "helper v1.0.0"} {
		after := before.settle(t, update).with(appended("", sums(t, "example.com/"+entering)))
		result, err := newInternet(t, nil).client().Analyze(t.Context(), before.change(after))
		if err != nil {
			t.Fatal(err)
		}
		want := strings.Replace(entering, " ", " ->", 1) + " unknown"
		if approvable(result) || !slices.Contains(summary(result), want) {
			t.Errorf("%s: %q, problems %q, want %q", update, summary(result), result.Problems, want)
		}
	}
}

// TestContentOfAVersionThatIsOnlyCompared adds the content hash of a version
// whose go.mod file takes part in the selection and loses.
func TestContentOfAVersionThatIsOnlyCompared(t *testing.T) {
	t.Parallel()

	before := newProject(t, "example.com/old v1.0.0", "example.com/web v1.2.3").settle(t, "example.com/deep v0.3.0")
	after := before.settle(t, "example.com/web v1.3.0").with(appended("", contentLine(t, "example.com/deep v0.1.0")))
	result, err := newInternet(t, nil).client().Analyze(t.Context(), before.change(after))
	if err != nil || !strings.Contains(strings.Join(result.Problems, "\n"), "gains example.com/deep@v0.1.0") {
		t.Errorf("updates %q, problems %q, error %v", summary(result), result.Problems, err)
	}
}

// TestAModuleThatIsNotBuiltCannotBe imports a package of such a module. The
// go command refuses, so what is recorded as not built is certain.
func TestAModuleThatIsNotBuiltCannotBe(t *testing.T) {
	t.Parallel()

	before := newProject(t, "example.com/hint v1.0.0")
	after := before.settle(t, "example.com/hint v1.1.0")
	result, err := newInternet(t, nil).client().Analyze(t.Context(), before.change(after))
	if err != nil || !slices.Contains(summary(result), "helper v1.0.0->v1.1.0 minor not built") {
		t.Fatalf("updates %q, problems %q, error %v", summary(result), result.Problems, err)
	}
	after.imports = append(slices.Clone(after.imports), "example.com/helper")
	if selected, err := after.judge(t); err == nil {
		t.Errorf("the go command builds it: %v", selected)
	}
}

func TestDependencyWithAStrangeModuleFile(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]string{"broken": "cannot be read", "renamed": "names another module"} {
		before := newProject(t, "example.com/"+name+" v1.0.0")
		after := before.with(all(inModule("v1.0.0", "v1.1.0"), inSums(sums(t, "example.com/"+name+" v1.0.0"), sums(t, "example.com/"+name+" v1.1.0"))))
		result, err := newInternet(t, nil).client().Analyze(t.Context(), before.change(after))
		if err != nil || !strings.Contains(strings.Join(result.Problems, "\n"), want) {
			t.Errorf("%s: problems %q, error %v", name, result.Problems, err)
		}
	}
}

func TestChecksumsAloneNeedAPerson(t *testing.T) {
	t.Parallel()

	before := newProject(t, "example.com/web v1.2.3")
	after := before.with(appended("", sums(t, "example.com/web v1.0.0")))
	result, err := newInternet(t, nil).client().Analyze(t.Context(), before.change(after))
	if err != nil || !slices.Equal(result.Problems, []string{"go.sum changes although go.mod does not"}) {
		t.Errorf("problems = %q, error %v", result.Problems, err)
	}
}

// TestEveryGuardOnTheOldFiles makes sure that a strange old version is not
// taken as an explanation for a strange new one.
func TestEveryGuardOnTheOldFiles(t *testing.T) {
	t.Parallel()

	before := newProject(t, "example.com/web v1.2.3")
	after := before.settle(t, "example.com/web v1.3.0")
	for name, edit := range map[string]func(*gomodule.Files){
		"replacement": appended("\nreplace example.com/helper => example.com/extra v1.0.0\n", ""),
		"go.sum line": appended("", "\n"),
		"lost hash":   inSums(moduleLine(t, "example.com/web v1.2.3"), ""),
	} {
		result, err := newInternet(t, nil).client().Analyze(t.Context(), before.with(edit).change(after))
		if err != nil || len(result.Problems) != 1 {
			t.Errorf("%s: problems %q, error %v", name, result.Problems, err)
		}
	}
}

func TestModuleThatMayBePrivate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		before  []string
		after   []string
		private []string
		owner   string
		secret  string
	}{
		{"configured", []string{"example.com/web v1.2.3", "example.com/extra v1.0.0"}, []string{"example.com/web v1.3.0"}, []string{"Example.com/EXTRA"}, owner, "extra"},
		{"configured, the update itself", []string{"example.com/web v1.2.3"}, []string{"example.com/web v1.3.0"}, []string{"example.com/**"}, owner, "web"},
		{"of the repository's owner", []string{"example.com/web v1.2.3", "example.com/extra v1.0.0"}, []string{"example.com/web v1.3.0"}, nil, "Extra", "extra"},
		{"named by a dependency", []string{"example.com/inside v1.0.0"}, []string{"example.com/inside v1.1.0"}, nil, owner, "build.corp"},
		{"the main module itself", []string{"example.com/cycle v1.0.0"}, []string{"example.com/cycle v1.1.0"}, nil, owner, "example.com/app"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			before := newProject(t, test.before...)
			change := before.change(before.settle(t, test.after...))
			change.Owner = test.owner
			world := newInternet(t, nil)
			result, err := world.client(test.private...).Analyze(t.Context(), change)
			if err != nil {
				t.Fatal(err)
			}
			if approvable(result) || world.wasAskedAbout(test.secret) {
				t.Errorf("accepted %v, or a public service was asked about it: %q", approvable(result), world.asked)
			}
		})
	}
}

func TestHostsThatMayBePrivate(t *testing.T) {
	t.Parallel()

	world := newInternet(t, nil)
	client := world.client("git.example.com/team", "*.corp.example.com", "github.com/acme-*", "forge.example.com/**", "code.example.com/a/")
	for path, want := range map[string]bool{
		"git.corp.example.com/team/secret": true, "corp.example.com/team/secret": false, "github.com/Acme-Labs/secret": true, "github.com/acme-labs": true,
		"github.com/acme/public": false, "forge.example.com/a/b/c": true, "code.example.com/a/b": true, "code.example.com/b": false,
		"golang.org/x/mod": false, "git.example.com/team/lib": true, "git.example.com/Team": true, "git.example.com/teams/lib": false,
		"server/lib": true, "git.server.internal/lib": true, "build.CORP/lib": true, "10.1.2.3/lib": true,
	} {
		if got := client.MayBePrivate(path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
	for name, ask := range map[string]func() error{
		"hashes":   func() error { _, err := client.Hashes(t.Context(), parseVersion("server/lib v1.0.0")); return err },
		"versions": func() error { _, err := client.Versions(t.Context(), "server/lib"); return err },
		"name":     func() error { _, err := client.Name(t.Context(), parseVersion("server/lib v1.0.0")); return err },
		"retraction": func() error {
			_, err := client.Retraction(t.Context(), parseVersion("server/lib v1.0.0"), []string{"v1.0.0", "v1.1.0", "v2.0.0+incompatible"})
			return err
		},
	} {
		if err := ask(); !errors.Is(err, gomodule.ErrPrivate) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if world.requests() != 0 {
		t.Errorf("a public service was asked about a module that may be private: %q", world.asked)
	}
}

func TestServicesThatFailOrLie(t *testing.T) {
	t.Parallel()

	before := newProject(t, "example.com/tool v1.2.0")
	after := before.settle(t, "example.com/tool v1.3.0")
	status := func(code int) func(http.ResponseWriter) {
		return func(writer http.ResponseWriter) { writer.WriteHeader(code) }
	}
	tests := []struct {
		name    string
		path    string
		answer  func(http.ResponseWriter)
		problem string
	}{
		{"proxy is down", "/example.com/tool/@v/v1.3.0.mod", status(http.StatusBadGateway), ""},
		{"proxy does not know it", "/example.com/tool/@v/v1.3.0.mod", status(http.StatusNotFound), "not a public module version"},
		{"proxy withdrew it", "/example.com/tool/@v/v1.3.0.mod", status(http.StatusGone), "not a public module version"},
		{"proxy hides a requirement", "/example.com/tool/@v/v1.3.0.mod", func(writer http.ResponseWriter) { _, _ = fmt.Fprint(writer, "module example.com/tool\n\ngo 1.21\n") }, "is not the one go.sum names"},
		{"database is down", "/sums/lookup/example.com/tool@v1.3.0", status(http.StatusInternalServerError), ""},
		{"database does not know it", "/sums/lookup/example.com/tool@v1.3.0", status(http.StatusNotFound), "the checksum database does not have"},
		{"database answers without proof", "/sums/lookup/example.com/tool@v1.3.0", func(writer http.ResponseWriter) {
			_, _ = fmt.Fprintf(writer, "0\n%s\n", sums(t, "example.com/tool v1.3.0"))
		}, ""},
		{"proof is missing", "/sums/tile/", status(http.StatusNotFound), ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			world := newInternet(t, func(writer http.ResponseWriter, path string) bool {
				if !strings.HasPrefix(path, test.path) {
					return false
				}
				test.answer(writer)
				return true
			})
			client := world.client()
			result, err := client.Analyze(t.Context(), before.change(after))
			if (err != nil) != (test.problem == "") {
				t.Fatalf("error = %v, problems = %q", err, result.Problems)
			}
			if err == nil && result.AskAgain != (strings.Contains(test.problem, "not a public") || strings.Contains(test.problem, "does not have")) {
				t.Errorf("ask again = %t for %q", result.AskAgain, result.Problems)
			}
			if err == nil && !strings.Contains(strings.Join(result.Problems, "\n"), test.problem) {
				t.Errorf("problems = %q, want %q", result.Problems, test.problem)
			}
			world.override = nil
			if again, err := client.Analyze(t.Context(), before.change(after)); err != nil || !approvable(again) {
				t.Errorf("not accepted once the service answers: %q %v", again.Problems, err)
			}
		})
	}
}

func TestBothKeysMustSign(t *testing.T) {
	t.Parallel()

	world, other := newInternet(t, nil), newInternet(t, nil)
	for name, keys := range map[string][]string{
		"first unknown": {other.keys[0], world.keys[1]}, "second unknown": {world.keys[0], other.keys[1]}, "unreadable": {"nonsense"}, "none": nil,
	} {
		options := world.options()
		options.Keys = keys
		client := gomodule.NewClient(options)
		if hashes, err := client.Hashes(t.Context(), parseVersion("example.com/web v1.3.0")); err == nil {
			t.Errorf("%s: accepted %v", name, hashes)
		}
	}
	if len(gomodule.PublicKeys()) != 2 {
		t.Error("the public database is checked with other keys than the go command uses")
	}
}

// TestRewrittenDatabase replaces the log by one with other records, signed
// with the same keys. The new log is longer, so no remembered proof shows
// the difference.
func TestRewrittenDatabase(t *testing.T) {
	t.Parallel()

	world := newInternet(t, nil)
	mustKnow := func(client *gomodule.Client, versions ...string) {
		for _, version := range versions {
			if _, err := client.Hashes(t.Context(), parseVersion(version)); err != nil {
				t.Fatalf("%s is refused: %v", version, err)
			}
		}
	}
	var log bytes.Buffer
	heads := &savedHeads{heads: map[string][]byte{}}
	options := world.options()
	options.LogHeads, options.Logger = heads, slog.New(slog.NewJSONHandler(&log, nil))
	client := gomodule.NewClient(options)
	mustKnow(client, "example.com/web v1.0.0", "example.com/web v1.2.3")
	saved := maps.Clone(heads.heads)
	world.restartDatabase()
	mustKnow(world.client(), "example.com/extra v1.0.0", "example.com/deep v0.1.0", "example.com/deep v0.2.0", "example.com/deep v0.3.0")
	for _, grownBy := range []string{"", "example.com/helper v1.0.0"} {
		if grownBy != "" {
			mustKnow(world.client(), grownBy)
		}
		_, err := client.Hashes(t.Context(), parseVersion("example.com/tool v1.3.0"))
		if !errors.Is(err, gomodule.ErrMisbehaving) || !strings.Contains(err.Error(), "example.com/tool@v1.3.0") || !strings.Contains(err.Error(), "docs/configuration.md") {
			t.Errorf("a log with another history: %v", err)
		}
	}
	records := logged(t, &log)
	if len(records) != 1 {
		t.Fatalf("%d records are logged for one log with another history that was seen twice: %q", len(records), records)
	}
	record := records[0]
	if record["level"] != "ERROR" || record["msg"] != gomodule.ErrMisbehaving.Error() || record["database"] != options.ChecksumDatabase || !strings.Contains(record["kind"], "does not continue") {
		t.Errorf("logged %q", record)
	}
	indented := func(note []byte) string { return strings.ReplaceAll(string(note), "\n", "\n\t") }
	if old := saved[record["verifier"]]; len(old) == 0 || !strings.Contains(record["proof"], "old database:\n\t"+indented(old)) {
		t.Errorf("the proof lacks the tree that %q had signed before:\n%s", record["verifier"], record["proof"])
	}
	for _, part := range []string{"new database:\n\tgo.sum database tree\n\t5\n", "— " + databaseName, "proof of misbehavior:\n\t"} {
		if !strings.Contains(record["proof"], part) {
			t.Errorf("the proof lacks %q:\n%s", part, record["proof"])
		}
	}
	if !maps.EqualFunc(heads.heads, saved, bytes.Equal) {
		t.Error("the other history replaced the state that was saved")
	}
}

// TestDatabaseThatAnswersWithAnotherRecord gets a record that is in the log,
// but of another version than the one asked for.
func TestDatabaseThatAnswersWithAnotherRecord(t *testing.T) {
	t.Parallel()

	var world *internet
	world = newInternet(t, func(writer http.ResponseWriter, path string) bool {
		if path != "/sums/lookup/example.com/web@v1.3.0" {
			return false
		}
		world.lookup(t.Context(), writer, "example.com/web@v1.2.3")
		return true
	})
	var log bytes.Buffer
	options := world.options()
	options.Logger = slog.New(slog.NewJSONHandler(&log, nil))
	client := gomodule.NewClient(options)
	for range 2 {
		if hashes, err := client.Hashes(t.Context(), parseVersion("example.com/web v1.3.0")); !errors.Is(err, gomodule.ErrMisbehaving) {
			t.Errorf("hashes = %v, error %v", hashes, err)
		}
	}
	records := logged(t, &log)
	if len(records) != 1 || !strings.Contains(records[0]["kind"], "another version") || !strings.Contains(records[0]["proof"], "example.com/web v1.2.3 h1:") {
		t.Errorf("logged %q", records)
	}
	world.override = nil
	for _, version := range []string{"example.com/web v1.2.3", "example.com/web v1.3.0"} {
		if _, err := client.Hashes(t.Context(), parseVersion(version)); err != nil {
			t.Errorf("%s is refused once the database answers what it was asked: %v", version, err)
		}
	}
}

// TestEveryWrongRecordIsEvidence asks about more versions than proofs are
// logged for, and gets the same record of another version for each.
func TestEveryWrongRecordIsEvidence(t *testing.T) {
	t.Parallel()

	const kept, asked = 16, 19
	var world *internet
	world = newInternet(t, func(writer http.ResponseWriter, path string) bool {
		if !strings.HasPrefix(path, "/sums/lookup/example.com/absent@") {
			return false
		}
		world.lookup(t.Context(), writer, "example.com/web@v1.2.3")
		return true
	})
	var log bytes.Buffer
	options := world.options()
	options.Keys = options.Keys[:1]
	options.Logger = slog.New(slog.NewJSONHandler(&log, nil))
	client := gomodule.NewClient(options)
	for range 2 {
		for number := range asked {
			version := fmt.Sprintf("example.com/absent v1.%d.0", number)
			_, err := client.Hashes(t.Context(), parseVersion(version))
			if !errors.Is(err, gomodule.ErrMisbehaving) {
				t.Fatalf("%s: %v", version, err)
			}
			if inLog := number < kept; inLog != strings.Contains(err.Error(), "the log has the proof, and") || inLog == strings.Contains(err.Error(), "the proof of earlier ones only") {
				t.Errorf("%s, of which the proof is logged (%t): %v", version, inLog, err)
			}
		}
	}
	var proofs, notices []string
	for _, record := range logged(t, &log) {
		if record["level"] != "ERROR" {
			t.Errorf("logged %q", record)
		}
		switch {
		case record["msg"] == gomodule.ErrMisbehaving.Error() && strings.Contains(record["kind"], "another version") && strings.Contains(record["proof"], "example.com/web v1.2.3 h1:"):
			proofs = append(proofs, record["version"])
		case strings.Contains(record["msg"], "are not logged") && record["verifier"] != "":
			notices = append(notices, record["msg"])
		default:
			t.Errorf("logged %q", record)
		}
	}
	var want []string
	for number := range kept {
		want = append(want, fmt.Sprintf("example.com/absent@v1.%d.0", number))
	}
	if !slices.Equal(proofs, want) {
		t.Errorf("proofs are logged for %q, want %q", proofs, want)
	}
	if len(notices) != 1 {
		t.Errorf("the log says %d times that it stops: %q", len(notices), notices)
	}
}

type savedHeads struct {
	heads    map[string][]byte
	failure  error
	conflict bool
}

func (s *savedHeads) LogHead(_ context.Context, verifier string) ([]byte, error) {
	return s.heads[verifier], s.failure
}

func (s *savedHeads) SaveLogHead(_ context.Context, verifier string, _, next []byte) (bool, error) {
	if s.conflict {
		s.conflict = false
		return false, nil
	}
	s.heads[verifier] = next
	return true, nil
}

// TestRewrittenDatabaseAfterARestart has nothing in memory to compare with.
func TestRewrittenDatabaseAfterARestart(t *testing.T) {
	t.Parallel()

	world := newInternet(t, nil)
	heads := &savedHeads{heads: map[string][]byte{}, conflict: true}
	ask := func(version string) error {
		options := world.options()
		options.LogHeads = heads
		_, err := gomodule.NewClient(options).Hashes(t.Context(), parseVersion(version))
		return err
	}
	for _, version := range []string{"example.com/web v1.0.0", "example.com/web v1.2.3"} {
		if err := ask(version); err != nil {
			t.Fatal(err)
		}
	}
	if len(heads.heads) != len(world.keys) {
		t.Errorf("%d heads are saved for %d keys", len(heads.heads), len(world.keys))
	}
	for name := range heads.heads {
		if !strings.HasPrefix(name, databaseName+"+") || strings.Count(name, "+") != 1 {
			t.Errorf("the head is saved for %q", name)
		}
	}
	saved := maps.Clone(heads.heads)
	world.restartDatabase()
	for _, version := range []string{"example.com/extra v1.0.0", "example.com/deep v0.1.0", "example.com/deep v0.2.0", "example.com/deep v0.3.0"} {
		if _, err := world.client().Hashes(t.Context(), parseVersion(version)); err != nil {
			t.Fatal(err)
		}
	}
	if err := ask("example.com/tool v1.3.0"); err == nil || !strings.Contains(err.Error(), "checking tree#2: downloaded inconsistent tile") {
		t.Errorf("a log with another history after a restart: %v", err)
	}
	if !maps.EqualFunc(heads.heads, saved, bytes.Equal) {
		t.Error("the other history replaced the state that was saved")
	}
	heads.failure = errors.New("down")
	if err := ask("example.com/web v1.0.0"); err == nil {
		t.Error("the state of the log could not be read, and the answer counts")
	}
}

// TestProxyAndPullRequestAgreeOnALie leaves only the checksum database to
// notice that a requirement is hidden.
func TestProxyAndPullRequestAgreeOnALie(t *testing.T) {
	t.Parallel()

	const lie = "module example.com/tool\n\ngo 1.21\n"
	hash, err := hashOf(lie)
	if err != nil {
		t.Fatal(err)
	}
	before := newProject(t, "example.com/tool v1.2.0")
	after := before.settle(t, "example.com/tool v1.3.0").with(inSums(moduleLine(t, "example.com/tool v1.3.0"), "example.com/tool v1.3.0/go.mod "+hash+"\n"))
	world := newInternet(t, func(writer http.ResponseWriter, path string) bool {
		if path != "/example.com/tool/@v/v1.3.0.mod" {
			return false
		}
		_, _ = fmt.Fprint(writer, lie)
		return true
	})
	client := world.client()
	result, err := client.Analyze(t.Context(), before.change(after))
	if err != nil || !strings.Contains(strings.Join(result.Problems, "\n"), "another hash for example.com/tool@v1.3.0 than the checksum database") {
		t.Errorf("problems = %q, error %v", result.Problems, err)
	}
	subject, versions := parseVersion("example.com/tool v1.2.0"), []string{"v1.2.0", "v1.3.0"}
	if withdrawn, err := client.Retraction(t.Context(), subject, versions); err == nil || !strings.Contains(err.Error(), "go.mod file of example.com/tool@v1.3.0 is not the one in the checksum database") {
		t.Errorf("the file the pull request vouched for says what is withdrawn: %q, %v", withdrawn, err)
	}
	world.override = nil
	if withdrawn, err := client.Retraction(t.Context(), subject, versions); err != nil || withdrawn != "" {
		t.Errorf("withdrawn = %q, %v once the proxy is honest", withdrawn, err)
	}
	if honest, err := client.Analyze(t.Context(), before.change(before.settle(t, "example.com/tool v1.3.0"))); err != nil || !approvable(honest) {
		t.Errorf("not accepted once the proxy is honest: %q %v", honest.Problems, err)
	}
}

// TestModuleThatNamesTooMany has one go.mod file name modules that are never read.
func TestModuleThatNamesTooMany(t *testing.T) {
	t.Parallel()

	before := newProject(t, "example.com/web v1.2.3")
	for name, test := range map[string]struct {
		modules int
		limit   int
		padding int
		want    string
	}{
		"few":           {modules: 5, limit: 10, want: ""},
		"too many":      {modules: 50, limit: 10, want: "too large"},
		"too much text": {modules: 1, limit: 10, padding: 2 << 20, want: "too much data"},
	} {
		lines := []string{"module example.com/web\n\ngo 1.21\n" + strings.Repeat("\n", test.padding)}
		for index := range test.modules {
			lines = append(lines, fmt.Sprintf("require example.com/unknown%d v1.0.0\n", index))
		}
		content := strings.Join(lines, "\n")
		hash, err := hashOf(content)
		if err != nil {
			t.Fatal(err)
		}
		known := made(t).sums[parseVersion("example.com/web v1.3.0")]
		world := newInternet(t, func(writer http.ResponseWriter, path string) bool {
			if path != "/example.com/web/@v/v1.3.0.mod" {
				return false
			}
			_, _ = fmt.Fprint(writer, content)
			return true
		})
		world.sumLines = func(path, version string) ([]byte, error) {
			return fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", path, version, known.Content, path, version, hash), nil
		}
		world.restartDatabase()
		after := before.with(all(inModule("v1.2.3", "v1.3.0"), inSums(sums(t, "example.com/web v1.2.3"), fmt.Sprintf("example.com/web v1.3.0 %s\nexample.com/web v1.3.0/go.mod %s\n", known.Content, hash))))
		result, err := world.client().LimitGraph(test.limit).Analyze(t.Context(), before.change(after))
		if err != nil || approvable(result) || !strings.Contains(strings.Join(result.Problems, "\n"), test.want) || test.want != "" && len(result.Problems) == 0 {
			t.Errorf("%s: problems %q, error %v", name, result.Problems, err)
		}
		if world.wasAskedAbout("unknown") {
			t.Errorf("%s: the public services were asked about modules that need a person anyway", name)
		}
	}
}

func TestGraphThatIsTooLarge(t *testing.T) {
	t.Parallel()

	before := newProject(t, "example.com/tool v1.2.0")
	modules := before.change(before.settle(t, "example.com/tool v1.3.0"))
	before = newProject(t, "example.com/old v1.0.0", "example.com/web v1.2.3").settle(t, "example.com/deep v0.3.0")
	versions := before.change(before.settle(t, "example.com/web v1.3.0"))
	for _, test := range []struct {
		name   string
		change gomodule.Change
		limit  int
		want   bool
	}{
		{"2 modules", modules, 2, true},
		{"1 too many", modules, 1, false},
		{"4 modules in 5 versions", versions, 5, true},
		{"1 version too many", versions, 4, false},
	} {
		result, err := newInternet(t, nil).client().LimitGraph(test.limit).Analyze(t.Context(), test.change)
		if err != nil || approvable(result) != test.want {
			t.Errorf("%s: problems %q, error %v", test.name, result.Problems, err)
		}
	}
}
