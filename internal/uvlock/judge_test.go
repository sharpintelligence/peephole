package uvlock_test

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/uvlock"
)

const prefix = "acme-example-"

func summary(result uvlock.Result) []string {
	var lines []string
	for _, moved := range result.Moved {
		line := fmt.Sprintf("%s %s->%s", strings.TrimPrefix(moved.Name, prefix), moved.OldVersion, moved.NewVersion)
		if moved.Direct {
			line += " direct"
		}
		if len(moved.Requires) > 0 {
			line += " requires " + strings.ReplaceAll(strings.Join(moved.Requires, " "), prefix, "")
		}
		lines = append(lines, line)
	}
	return lines
}

// mustAgree fails if uv refuses the lock file, if it would install anything
// but the recorded versions, or if the index states other files.
func mustAgree(t *testing.T, before, after project, result uvlock.Result) {
	t.Helper()
	if err := after.accepts(t); err != nil {
		t.Errorf("uv refuses what was accepted: %v", err)
	}
	if _, err := after.installs(t); err != nil {
		t.Errorf("uv does not install what was accepted: %v", err)
	}
	want := before.installed(t)
	for _, moved := range result.Moved {
		if want[moved.Name] != moved.OldVersion {
			t.Errorf("%s was at %s, not at %s", moved.Name, want[moved.Name], moved.OldVersion)
		}
		want[moved.Name] = moved.NewVersion
		if named, stated := uvlock.Digest(moved.Files), after.index.stated(t, moved); named != stated {
			t.Errorf("%s: the lock file names %s and the index states %s\n%s", moved.Name, named, stated, after.lock)
		}
	}
	if got := after.installed(t); !maps.Equal(want, got) {
		t.Errorf("recorded %v\nuv installs %v", want, got)
	}
}

func TestUpgrades(t *testing.T) {
	t.Parallel()

	everything := []string{"acme-example-glob", "acme-example-match", "acme-example-fast", "acme-example-tool", "acme-example-source", "acme-example-late", "acme-example-slim", spelt}
	old := []string{
		"acme-example-glob 3.4.0", "acme-example-brace 2.0.0", "acme-example-match 1.0.0", "acme-example-fast 1.0.0", "acme-example-tool 1.0.0",
		"acme-example-extra 1.0.0", "acme-example-source 1.0.0", "acme-example-late 1.0.0", "acme-example-slim 1.0.0", spelt + " 1.0.0",
	}
	tests := []struct {
		name    string
		earlier []string
		out     []string
		upgrade []string
		want    []string
		problem string
	}{
		{name: "one package", out: []string{"acme-example-glob 3.4.1"}, upgrade: []string{"acme-example-glob"}, want: []string{"glob 3.4.0->3.4.1 direct"}},
		{
			name: "two packages, one with wheels for platforms and a new one among them",
			out:  []string{"acme-example-glob 3.4.1", "acme-example-fast 1.1.0"}, upgrade: []string{"acme-example-glob", "acme-example-fast"},
			want: []string{"fast 1.0.0->1.1.0 direct", "glob 3.4.0->3.4.1 direct"},
		},
		{
			name: "a package and one it depends on, which the project does not name",
			out:  []string{"acme-example-match 1.0.1", "acme-example-brace 2.1.0"}, upgrade: []string{"acme-example-match"},
			want: []string{"brace 2.0.0->2.1.0", "match 1.0.0->1.0.1 direct requires brace"},
		},
		{name: "only a package the project does not name", out: []string{"acme-example-brace 2.1.0"}, upgrade: []string{"acme-example-brace"}, want: []string{"brace 2.0.0->2.1.0"}},
		{
			name: "over a major version", earlier: []string{"acme-example-glob 3.4.1"}, out: []string{"acme-example-glob 4.0.0"}, upgrade: []string{"acme-example-glob"},
			want: []string{"glob 3.4.1->4.0.0 direct"},
		},
		{name: "everything at once", out: []string{"acme-example-glob 3.4.1", "acme-example-fast 1.1.0", "acme-example-match 1.0.1", "acme-example-brace 2.1.0"}, upgrade: everything, want: []string{
			"brace 2.0.0->2.1.0", "fast 1.0.0->1.1.0 direct", "glob 3.4.0->3.4.1 direct", "match 1.0.0->1.0.1 direct requires brace",
		}},
		{name: "nothing is newer", upgrade: everything},
		{name: "a package whose old files spell its name as its publisher did", out: []string{spelt + " 1.1.0"}, upgrade: []string{spelt}, want: []string{"spelt 1.0.0->1.1.0 direct"}},
		{
			name: "a package whose new files spell its name as its publisher did", earlier: []string{spelt + " 1.1.0"}, out: []string{spelt + " 1.2.0"}, upgrade: []string{spelt},
			want: []string{"spelt 1.1.0->1.2.0 direct"},
		},
		{name: "a new edge to a package that is there", out: []string{"acme-example-tool 1.1.0"}, upgrade: []string{"acme-example-tool"}, problem: "only the version, the sdist and the wheels"},
		{
			name: "a new package", earlier: []string{"acme-example-tool 1.1.0"}, out: []string{"acme-example-tool 1.2.0", "acme-example-fresh 1.0.0"}, upgrade: []string{"acme-example-tool"},
			problem: "a package was added, removed or put elsewhere",
		},
		{name: "a package that is gone", out: []string{"acme-example-slim 1.1.0"}, upgrade: []string{"acme-example-slim"}, problem: "a package was added, removed or put elsewhere"},
		{name: "a package without wheels", out: []string{"acme-example-source 1.1.0"}, upgrade: []string{"acme-example-source"}, problem: "it names no wheel"},
		{name: "a post-release", out: []string{"acme-example-late 1.0.0.post1"}, upgrade: []string{"acme-example-late"}, problem: "not a version of plain numbers"},
		{
			name: "a release without the wheel of a platform", earlier: []string{"acme-example-fast 1.1.0"}, out: []string{"acme-example-fast 1.2.0"}, upgrade: []string{"acme-example-fast"},
			problem: "the old version has a wheel for cp39-abi3-win_amd64",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			before := newProject(t, everything, slices.Concat(old, test.earlier)...)
			after := before.upgrade(t, test.upgrade, test.out...)
			result := uvlock.Compare([]byte(before.lock), []byte(after.lock))
			if got := summary(result); !slices.Equal(got, test.want) {
				t.Errorf("moved = %q, want %q", got, test.want)
			}
			if test.problem == "" {
				if len(result.Problems) > 0 {
					t.Fatalf("problems = %q\n%s", result.Problems, after.lock)
				}
				mustAgree(t, before, after, result)
			} else if !strings.Contains(strings.Join(result.Problems, "\n"), test.problem) {
				t.Errorf("problems = %q, want %q", result.Problems, test.problem)
			}
		})
	}
}

func TestWrittenLikeUv(t *testing.T) {
	t.Parallel()

	requires := []string{"acme-example-match", "acme-example-fast", "acme-example-source", "acme-example-glob"}
	old := []string{"acme-example-match 1.0.0", "acme-example-brace 2.0.0", "acme-example-fast 1.0.0", "acme-example-source 1.0.0", "acme-example-glob 3.4.0"}
	before := newProject(t, requires, old...)
	if want := lockOf(t, requires, old...); before.lock != want {
		t.Errorf("uv writes\n%s\nand the tests\n%s", before.lock, want)
	}
	after := before.upgrade(t, requires, "acme-example-match 1.0.1", "acme-example-brace 2.1.0", "acme-example-fast 1.1.0", "acme-example-glob 3.4.1")
	want := lockOf(t, requires, "acme-example-match 1.0.1", "acme-example-brace 2.1.0", "acme-example-fast 1.1.0", "acme-example-source 1.0.0", "acme-example-glob 3.4.1")
	if after.lock != want {
		t.Errorf("uv writes\n%s\nand the tests\n%s", after.lock, want)
	}
}

// asking returns the pyproject.toml of a project that names one package twice,
// written over several lines as people and bots write it.
func asking(glob string) string {
	return "[project]\nname = \"" + appName + "\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\n    \"Acme_Example.Glob>=" + glob + "\",\n    \"acme-example-brace>=2.0.0\",\n]\n" +
		"\n[dependency-groups]\ndev = [\n    \"acme-example-glob==" + glob + " ; python_version >= '3.9'\",\n]\n"
}

func TestUvLocksARaisedRequirement(t *testing.T) {
	t.Parallel()

	before := project{index: newIndex(t, "acme-example-glob 3.4.0", "acme-example-brace 2.0.0"), directory: t.TempDir()}
	write := func(p project, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(p.directory, "pyproject.toml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(before, asking("3.4.0"))
	before = before.run(t, "lock")
	after := before.with(t, before.lock)
	write(after, asking("3.4.1"))
	after = after.upgrade(t, []string{"acme-example-glob"}, "acme-example-glob 3.4.1", "acme-example-brace 2.1.0")

	result := uvlock.CompareWithProject([]byte(before.lock), []byte(after.lock), uvlock.Project{Before: []byte(asking("3.4.0")), After: []byte(asking("3.4.1"))})
	if len(result.Problems) > 0 || !slices.Equal(summary(result), []string{"glob 3.4.0->3.4.1 direct"}) || !result.Moved[0].Raised {
		t.Fatalf("result = %+v\n%s", result, after.lock)
	}
	mustAgree(t, before, after, result)

	if result := uvlock.Compare([]byte(before.lock), []byte(after.lock)); len(result.Problems) == 0 {
		t.Error("the lock file alone was accepted, though it says something else about the project")
	}
}
