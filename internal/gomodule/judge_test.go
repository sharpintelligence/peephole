package gomodule_test

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	owner    = "acme"
	mainPath = "example.com/app"
)

// goCommand runs the real go command offline against the made-up proxy.
func goCommand(t *testing.T, directory string, args ...string) (string, error) {
	t.Helper()
	shared := made(t)
	command := exec.CommandContext(t.Context(), "go", args...) //nolint:gosec // the arguments are written in this test
	command.Dir = directory
	command.Env = append(os.Environ(),
		"GOENV=off", "GOPROXY=file://"+shared.proxy, "GOSUMDB=off", "GONOPROXY=none", "GOPRIVATE=",
		"GOFLAGS=-modcacherw", "GOWORK=off", "GOTOOLCHAIN=local", "GO111MODULE=on", "GOMODCACHE="+shared.cache)
	output, err := command.Output()
	var failed *exec.ExitError
	if errors.As(err, &failed) {
		return string(output), fmt.Errorf("go %s: %s", strings.Join(args, " "), failed.Stderr)
	}
	return string(output), err
}

// project is a main module that imports some packages.
type project struct {
	imports []string
	files   gomodule.Files
}

func (p project) write(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	for name, content := range map[string][]byte{"main.go": source("main", "func main() {}", p.imports), "go.mod": p.files.Module, "go.sum": p.files.Checksums} {
		if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// settle lets the go command write go.mod and go.sum, as an update bot does.
func (p project) settle(t *testing.T, versions ...string) project {
	t.Helper()
	directory := p.write(t)
	arguments := []string{"get"}
	for _, required := range versions {
		arguments = append(arguments, strings.Replace(required, " ", "@", 1))
	}
	for _, step := range [][]string{arguments, {"mod", "tidy"}} {
		if _, err := goCommand(t, directory, step...); err != nil {
			t.Fatal(err)
		}
	}
	p.files = gomodule.Files{Module: read(t, filepath.Join(directory, "go.mod")), Checksums: read(t, filepath.Join(directory, "go.sum"))}
	return p
}

func newProject(t *testing.T, versions ...string) project {
	t.Helper()
	return newProjectFor(t, "1.21", versions...)
}

func newProjectFor(t *testing.T, goVersion string, versions ...string) project {
	t.Helper()
	created := project{files: gomodule.Files{Module: []byte("module " + mainPath + "\n\ngo " + goVersion + "\n")}}
	for _, required := range versions {
		created.imports = append(created.imports, parseVersion(required).Path)
	}
	return created.settle(t, versions...)
}

// judge builds the project and returns the version of every module in the build.
func (p project) judge(t *testing.T) (map[string]string, error) {
	t.Helper()
	directory := p.write(t)
	if _, err := goCommand(t, directory, "build", "-mod=readonly", "-o", os.DevNull, "./..."); err != nil {
		return nil, err
	}
	output, err := goCommand(t, directory, "list", "-mod=readonly", "-m", "all")
	if err != nil {
		return nil, err
	}
	selected := map[string]string{}
	for line := range strings.Lines(output) {
		if found := parseVersion(strings.TrimSpace(line)); found.Version != "" {
			selected[found.Path] = found.Version
		}
	}
	return selected, nil
}

func (p project) change(after project) gomodule.Change {
	return gomodule.Change{Owner: owner, Before: p.files, After: after.files}
}

// compiled returns the modules that provide a package to the build or its tests.
func (p project) compiled(t *testing.T) map[string]bool {
	t.Helper()
	output, err := goCommand(t, p.write(t), "list", "-mod=readonly", "-deps", "-test", "-f", "{{with .Module}}{{.Path}}{{end}}", "./...")
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for line := range strings.Lines(output) {
		used[strings.TrimSpace(line)] = true
	}
	return used
}

// approvable reports whether nothing in the result needs a person.
func approvable(result gomodule.Result) bool {
	for _, update := range result.Updates {
		if update.Kind == version.Unknown {
			return false
		}
	}
	return len(result.Problems) == 0
}

func (p project) mustBuild(t *testing.T) map[string]string {
	t.Helper()
	selected, err := p.judge(t)
	if err != nil {
		t.Fatal(err)
	}
	return selected
}

// mustAgree fails if the go command refuses the change or selects anything
// but the recorded versions.
func mustAgree(t *testing.T, before map[string]string, after project, result gomodule.Result) {
	t.Helper()
	want := maps.Clone(before)
	got, err := after.judge(t)
	if err != nil {
		t.Fatalf("the go command refuses what was accepted: %v", err)
	}
	used := after.compiled(t)
	for _, update := range result.Updates {
		if update.NotBuilt && used[update.Package] {
			t.Errorf("%s is recorded as not built, and the go command compiles it", update.Package)
		}
		if update.OldVersion != "" && want[update.Package] != update.OldVersion {
			t.Errorf("%s was at %s, not at %s", update.Package, want[update.Package], update.OldVersion)
		}
		want[update.Package] = update.NewVersion
	}
	for _, removed := range result.Removed {
		delete(want, parseVersion(removed).Path)
	}
	if !maps.Equal(want, got) {
		t.Errorf("recorded %v\nthe go command selects %v", want, got)
	}
}

func summary(result gomodule.Result) []string {
	var lines []string
	for _, update := range result.Updates {
		lines = append(lines, fmt.Sprintf("%s %s->%s %s", strings.TrimPrefix(update.Package, "example.com/"), update.OldVersion, update.NewVersion, update.Kind))
	}
	for index, update := range result.Updates {
		if update.NotBuilt {
			lines[index] += " not built"
		}
	}
	for _, removed := range result.Removed {
		lines = append(lines, "removed "+strings.TrimPrefix(removed, "example.com/"))
	}
	return lines
}

func TestUpdates(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		before     []string
		after      []string
		want       []string
		approvable bool
	}{
		{"minor update", []string{"example.com/web v1.2.3"}, []string{"example.com/web v1.3.0"}, []string{"web v1.2.3->v1.3.0 minor"}, true},
		{"indirect module moves along", []string{"example.com/tool v1.2.0", "example.com/web v1.2.3"}, []string{"example.com/tool v1.3.0"}, []string{"helper v1.0.0->v1.1.0 minor", "tool v1.2.0->v1.3.0 minor"}, true},
		{"modules below an unpruned one", []string{"example.com/old v1.0.0"}, []string{"example.com/old v1.1.0"}, []string{"deep v0.1.0->v0.2.0 major", "middle v1.0.0->v1.1.0 minor", "old v1.0.0->v1.1.0 minor"}, true},
		{"indirect module disappears", []string{"example.com/slim v1.0.0", "example.com/old v1.0.0"}, []string{"example.com/slim v1.1.0"}, []string{"slim v1.0.0->v1.1.0 minor", "removed extra v1.0.0"}, true},
		{"without go.mod file", []string{"example.com/legacy v2.0.0+incompatible"}, []string{"example.com/legacy v2.1.0+incompatible"}, []string{"legacy v2.0.0+incompatible->v2.1.0+incompatible minor"}, true},
		{"without a tag", []string{"example.com/nightly " + nightlyOld}, []string{"example.com/nightly " + nightlyNew}, []string{"nightly " + nightlyOld + "->" + nightlyNew + " major"}, true},
		{"module that only takes part in the selection", []string{"example.com/hint v1.0.0"}, []string{"example.com/hint v1.1.0"}, []string{"helper v1.0.0->v1.1.0 minor not built", "hint v1.0.0->v1.1.0 minor"}, true},
		{
			"modules the selection sees only through an unpruned one",
			[]string{"example.com/ancient v1.0.0"},
			[]string{"example.com/ancient v1.1.0"},
			[]string{"ancient v1.0.0->v1.1.0 minor", "helper v1.0.0->v1.1.0 minor not built", "hint v1.0.0->v1.1.0 minor not built", "relay v1.0.0->v1.1.0 minor not built"},
			true,
		},
		{"new module", []string{"example.com/tool v1.3.0"}, []string{"example.com/tool v1.4.0"}, nil, false},
		{"downgrade", []string{"example.com/web v1.3.0"}, []string{"example.com/web v1.2.3"}, []string{"web v1.3.0->v1.2.3 unknown"}, false},
		{"older version without a tag", []string{"example.com/nightly " + nightlyNew}, []string{"example.com/nightly " + nightlyOld}, []string{"nightly " + nightlyNew + "->" + nightlyOld + " unknown"}, false},
		{"update that lowers another module", []string{"example.com/loose v1.0.0"}, []string{"example.com/loose v1.1.0", "example.com/helper v1.0.0"}, []string{"helper v1.2.0->v1.0.0 unknown", "loose v1.0.0->v1.1.0 minor"}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			before := newProject(t, test.before...)
			after := before.settle(t, test.after...)
			result, err := newInternet(t, nil).client().Analyze(t.Context(), before.change(after))
			if err != nil {
				t.Fatal(err)
			}
			if got := summary(result); test.want != nil && !slices.Equal(got, test.want) {
				t.Errorf("updates = %q, want %q", got, test.want)
			}
			if got := approvable(result); got != test.approvable {
				t.Errorf("approvable = %v, problems %q\n%s", got, result.Problems, after.files.Module)
			}
			if test.approvable {
				mustAgree(t, before.mustBuild(t), after, result)
			}
			for _, update := range result.Updates {
				if update.OldVersion != "" && update.NewDigest == "" || update.Datasource != "go" {
					t.Errorf("%s has no digest or another datasource: %+v", update.Package, update)
				}
				chosen := slices.ContainsFunc(append(slices.Clone(test.before), test.after...), func(required string) bool { return strings.HasPrefix(required, update.Package+" ") })
				if test.approvable && update.Indirect == chosen {
					t.Errorf("%s is indirect: %t", update.Package, update.Indirect)
				}
			}
		})
	}
}
