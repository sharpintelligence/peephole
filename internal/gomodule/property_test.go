package gomodule_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/gomodule"
)

// hostileModuleLines are put at every place of go.mod.
var hostileModuleLines = []string{
	"replace example.com/web => example.com/extra v1.0.0", "exclude example.com/web v1.3.0", "toolchain go1.22.0", "godebug panicnil=1",
	"require example.com/extra v1.0.0", "\texample.com/extra v1.0.0", "\texample.com/web v1.0.0", "\texample.com/helper v1.2.0 // indirect",
	"// a comment", "retract v1.0.0", "tool example.com/web", "ignore ./internal", "go 1.22", ")", "require (", "surprise", "",
}

// mutations changes a text in every line: without it, twice, and replaced or
// followed by each of the other lines.
func mutations(text string, others []string) []string {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	var found []string
	add := func(changed []string) { found = append(found, strings.Join(changed, "\n")+"\n") }
	for index, line := range lines {
		add(slices.Delete(slices.Clone(lines), index, index+1))
		add(slices.Insert(slices.Clone(lines), index, line))
		for _, other := range others {
			add(slices.Replace(slices.Clone(lines), index, index+1, other))
			add(slices.Insert(slices.Clone(lines), index, other))
		}
		for at := range len(line) {
			add(slices.Replace(slices.Clone(lines), index, index+1, line[:at]+" "+line[at:]))
		}
	}
	return found
}

// otherVersions writes each requirement with every published version.
func otherVersions(module string) []string {
	var lines []string
	for line := range strings.Lines(module) {
		words := strings.Fields(line)
		if len(words) < 2 || !strings.HasPrefix(words[0], "example.com/") {
			continue
		}
		for known := range published {
			if subject := parseVersion(known); subject.Path == words[0] {
				lines = append(lines, strings.TrimRight(strings.Replace(line, words[1], subject.Version, 1), "\n"))
			}
		}
	}
	slices.Sort(lines)
	return slices.Compact(lines)
}

// TestMutatedChanges changes one line of go.mod, go.sum or both at a time.
// Whatever is still accepted must build, and the go command must select
// exactly the recorded versions.
func TestMutatedChanges(t *testing.T) {
	t.Parallel()

	before := newProject(t, "example.com/tool v1.2.0", "example.com/web v1.2.3", "example.com/old v1.0.0")
	genuine := before.settle(t, "example.com/tool v1.3.0", "example.com/old v1.1.0")
	var everySum []string
	for known := range published {
		everySum = append(everySum, strings.Split(strings.TrimSpace(sums(t, known)), "\n")...)
	}
	slices.Sort(everySum)
	var changed []gomodule.Files
	for _, module := range mutations(string(genuine.files.Module), append(otherVersions(string(genuine.files.Module)), hostileModuleLines...)) {
		changed = append(changed, gomodule.Files{Module: []byte(module), Checksums: genuine.files.Checksums})
		changed = append(changed, gomodule.Files{Module: []byte(module), Checksums: []byte(strings.Join(everySum, "\n") + "\n")})
	}
	for _, checksums := range mutations(string(genuine.files.Checksums), append(slices.Clone(everySum), hostileModuleLines...)) {
		changed = append(changed, gomodule.Files{Module: genuine.files.Module, Checksums: []byte(checksums)})
	}
	client := newInternet(t, nil).client()
	old := before.mustBuild(t)
	seen, accepted := map[string]bool{}, 0
	for _, files := range changed {
		key := string(files.Module) + "\x00" + string(files.Checksums)
		if seen[key] {
			continue
		}
		seen[key] = true
		after := project{imports: genuine.imports, files: files}
		result, err := client.Analyze(t.Context(), before.change(after))
		if err != nil {
			t.Fatal(err)
		}
		if !approvable(result) {
			continue
		}
		accepted++
		mustAgree(t, old, after, result)

		if t.Failed() {
			t.Fatalf("accepted %q for\n%s\n%s", summary(result), files.Module, files.Checksums)
		}
	}
	const fewest = 2
	if accepted < fewest || len(seen) < accepted*fewest {
		t.Errorf("%d of %d changes are accepted, so this test proves nothing", accepted, len(seen))
	}
	t.Logf("%d of %d changes are accepted", accepted, len(seen))
}
