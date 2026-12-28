package uvlock_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/uvlock"
)

const (
	glob         = "acme-example-glob"
	brace        = "acme-example-brace"
	match        = "acme-example-match"
	fast         = "acme-example-fast"
	otherHash    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	globWheel    = publicIndex + "/packages/acme_example_glob-3.4.1-py3-none-any.whl"
	changedWheel = otherHost + "/changed/acme_example_glob-3.4.1-py3-none-any.whl"
	alike        = "acme-example-g1ob"
	alikeWheel   = otherHost + "/alike/acme_example_g1ob-3.4.1-py3-none-any.whl"
	renamedSdist = otherHost + "/renamed/acme_example_fast-1.0.0.tar.gz"
	globMoves    = "glob 3.4.0->3.4.1 direct"
	notHarmless  = "only the version, the sdist and the wheels"
	notWritten   = "uv does not write"
	wrongName    = "is not named acme_example_glob-3.4.1- and its tags"
	noWheelNamed = "the old version has a wheel for cp39-abi3-win_amd64"
)

var (
	attacked  = []string{glob, match, fast}
	oldLocked = []string{glob + " 3.4.0", brace + " 2.0.0", match + " 1.0.0", fast + " 1.0.0"}
	allOut    = []string{
		glob + " 3.4.0", glob + " 3.4.1", glob + " 4.0.0", brace + " 2.0.0", brace + " 2.1.0", match + " 1.0.0", match + " 1.0.1",
		fast + " 1.0.0", fast + " 1.1.0", "acme-example-extra 1.0.0",
	}
)

// moving returns the releases that are locked after some packages moved.
func moving(moved ...string) []string {
	locked := slices.Clone(oldLocked)
	for _, known := range moved {
		name, _ := split(known)
		locked[slices.IndexFunc(locked, func(old string) bool { return strings.HasPrefix(old, name+" ") })] = known
	}
	return locked
}

func swap(t *testing.T, text, old, replacement string) string {
	t.Helper()
	if strings.Count(text, old) != 1 {
		t.Fatalf("%q is there %d times in\n%s", old, strings.Count(text, old), text)
	}
	return strings.Replace(text, old, replacement, 1)
}

// blockOf returns the block of a package, with the empty line above it.
func blockOf(t *testing.T, lock, name string) string {
	t.Helper()
	_, found, exists := strings.Cut(lock, "\n[[package]]\nname = \""+name+"\"\n")
	if !exists {
		t.Fatalf("%s has no block in\n%s", name, lock)
	}
	found, _, _ = strings.Cut(found, "\n[[package]]\n")
	return "\n[[package]]\nname = \"" + name + "\"\n" + found
}

func lineOf(t *testing.T, lock, part string) string {
	t.Helper()
	for line := range strings.Lines(lock) {
		if strings.Contains(line, part) {
			return line
		}
	}
	t.Fatalf("no line has %q in\n%s", part, lock)
	return ""
}

// inLine changes the one line that has a part.
func inLine(part, old, replacement string) func(*testing.T, string) string {
	return func(t *testing.T, lock string) string {
		t.Helper()
		line := lineOf(t, lock, part)
		return swap(t, lock, line, swap(t, line, old, replacement))
	}
}

// hashOf returns the hash that a line states for a file.
func hashOf(t *testing.T, line string) string {
	t.Helper()
	const kind = "sha256:"
	_, hash, found := strings.Cut(line, kind)
	if !found || len(hash) < len(otherHash) {
		t.Fatalf("no hash is in %q", line)
	}
	return kind + hash[:len(otherHash)]
}

// sizeOf returns the part of a line that states the size of a file.
func sizeOf(t *testing.T, line string) string {
	t.Helper()
	_, size, found := strings.Cut(line, ", size = ")
	size, _, ended := strings.Cut(size, ",")
	if !found || !ended {
		t.Fatalf("no size is in %q", line)
	}
	return ", size = " + size
}

// withoutWheels takes the list of wheels out of the block of a package.
func withoutWheels(t *testing.T, lock, name string) string {
	t.Helper()
	block := blockOf(t, lock, name)
	kept, _, _ := strings.Cut(block, "wheels = [\n")
	return swap(t, lock, block, kept)
}

func sourceOf(source string) string {
	return "source = { " + source + " }"
}

const fromIndex = `registry = "https://pypi.org/simple"`

// attack is a lock file that somebody changed by hand. By default only glob
// moves, and the change is made to the new file. What uv did before 0.14.0 is
// in before014, where it differs from uv.
type attack struct {
	threat    string
	name      string
	moved     []string
	both      bool
	backwards bool
	change    func(t *testing.T, lock string) string
	problem   string
	listed    []string
	index     bool
	uv        verdict
	before014 verdict
	fails     string
	builds    string
}

// verdict is what the real uv did with a changed lock file, for the changes
// that it can judge with nothing but the local servers. What it accepts it
// takes for current and installs. What it only locks it takes for current and
// then fails to install.
type verdict string

const (
	notAsked  verdict = ""
	accepts   verdict = "accepts"
	onlyLocks verdict = "only locks"
	refuses   verdict = "refuses"
)

func verdictOf(t *testing.T, changed project) (verdict, []string, error) {
	t.Helper()
	checked := changed.accepts(t)
	built, installed := changed.installs(t)
	switch {
	case checked == nil && installed == nil:
		return accepts, built, nil
	case checked == nil:
		return onlyLocks, built, installed
	case installed == nil:
		t.Fatalf("uv installs from a lock file that it does not take for current: %v", checked)
	}
	return refuses, built, checked
}

// onlyElsewhere returns the files that the other host has and the index does
// not: a wheel of glob 3.4.1 with other content, a wheel of a project whose
// name only looks like glob, and the source archive of fast 1.1.0 under the
// name of another version.
func onlyElsewhere(t *testing.T) map[string][]byte {
	t.Helper()
	return map[string][]byte{
		changedWheel: wheel(t, glob, "3.4.1", anyPlatform, []string{"acme-example-unwanted; python_version < '3'"}),
		alikeWheel:   wheel(t, alike, "3.4.1", anyPlatform, nil),
		renamedSdist: filesOf(t, fast+" 1.1.0")[0].content,
	}
}

func attacks() []attack {
	globSource := func(source string) func(*testing.T, string) string {
		return func(t *testing.T, lock string) string {
			t.Helper()
			block := blockOf(t, lock, glob)
			return swap(t, lock, block, swap(t, block, sourceOf(fromIndex), sourceOf(source)))
		}
	}
	replace := func(old, replacement string) func(*testing.T, string) string {
		return func(t *testing.T, lock string) string {
			t.Helper()
			return swap(t, lock, old, replacement)
		}
	}
	above := func(part, line string) func(*testing.T, string) string {
		return func(t *testing.T, lock string) string {
			t.Helper()
			found := lineOf(t, lock, part)
			return swap(t, lock, found, line+"\n"+found)
		}
	}
	changedContent := func(sized func(size int) string) func(*testing.T, string) string {
		return func(t *testing.T, lock string) string {
			t.Helper()
			content := onlyElsewhere(t)[changedWheel]
			sum := sha256.Sum256(content)
			line := lineOf(t, lock, globWheel)
			lock = inLine(globWheel, hashOf(t, line), "sha256:"+hex.EncodeToString(sum[:]))(t, lock)
			if sized != nil {
				lock = inLine(globWheel, sizeOf(t, line), sized(len(content)))(t, lock)
				return swap(t, lock, globWheel, changedWheel)
			}
			genuine, err := strconv.Atoi(strings.TrimPrefix(sizeOf(t, line), ", size = "))
			if err != nil {
				t.Fatal(err)
			}
			if len(content) <= genuine {
				t.Fatalf("the changed wheel has %d bytes, and the case needs more than the %d of the genuine one", len(content), genuine)
			}
			return swap(t, lock, globWheel, changedWheel)
		}
	}
	without := func(part string) func(*testing.T, string) string {
		return func(t *testing.T, lock string) string {
			t.Helper()
			return swap(t, lock, lineOf(t, lock, part), "")
		}
	}
	return []attack{
		{threat: "T1", uv: accepts, name: "a second package moves", listed: []string{"brace 2.0.0->2.1.0", globMoves}, change: func(t *testing.T, lock string) string {
			t.Helper()
			return swap(t, lock, blockOf(t, lock, brace), blockOf(t, lockOf(t, attacked, moving(brace+" 2.1.0")...), brace))
		}},
		{threat: "T2", uv: accepts, name: "a wheel from another host", index: true, change: replace(globWheel, otherHost+"/packages/acme_example_glob-3.4.1-py3-none-any.whl")},
		{threat: "T2", uv: accepts, name: "a changed wheel from another host, with its hash and its size", index: true, change: changedContent(func(size int) string { return fmt.Sprintf(", size = %d", size) })},
		{threat: "T2", uv: onlyLocks, before014: accepts, fails: "Size mismatch", name: "a changed wheel from another host, with its hash and the size of the genuine one", index: true, change: changedContent(nil)},
		{threat: "T2", uv: accepts, name: "a changed wheel from another host, with its hash and no size", problem: "not written as uv writes a file of pypi.org", change: changedContent(func(int) string { return "" })},
		{threat: "T2", uv: onlyLocks, fails: "404 Not Found", name: "a wheel from another place of the same host", index: true, change: replace(globWheel, publicIndex+"/other/acme_example_glob-3.4.1-py3-none-any.whl")},
		{threat: "T2", uv: onlyLocks, fails: "Hash mismatch", name: "a hash of other content", index: true, change: func(t *testing.T, lock string) string {
			t.Helper()
			return inLine(globWheel, hashOf(t, lineOf(t, lock, globWheel)), "sha256:"+otherHash)(t, lock)
		}},
		{threat: "T2", uv: accepts, name: "a higher size", index: true, change: inLine(globWheel, ", upload-time", "0, upload-time")},
		{threat: "T2", uv: onlyLocks, before014: accepts, fails: "Size mismatch", name: "a lower size", index: true, change: func(t *testing.T, lock string) string {
			t.Helper()
			return inLine(globWheel, sizeOf(t, lineOf(t, lock, globWheel)), ", size = 1")(t, lock)
		}},
		{threat: "T2", uv: accepts, name: "another upload time", index: true, change: inLine(globWheel, `upload-time = "2026-`, `upload-time = "2025-`)},
		{threat: "T2", name: "a wheel without encryption", problem: "not written as uv writes a file of pypi.org", change: replace(globWheel, "http://pypi.org/packages/acme_example_glob-3.4.1-py3-none-any.whl")},
		{threat: "T2", name: "a wheel named twice", problem: "is named twice", change: func(t *testing.T, lock string) string {
			t.Helper()
			line := lineOf(t, lock, globWheel)
			return swap(t, lock, line, line+line)
		}},
		{threat: "T2", uv: onlyLocks, fails: "404 Not Found", name: "a wheel under another spelling of its name, which the index does not have", index: true, change: replace(globWheel, publicIndex+"/packages/Acme.Example_Glob-3.4.1-py3-none-any.whl")},
		{threat: "T2", uv: refuses, fails: "as wheel filename", name: "a wheel whose name is written with hyphens, which the index does not have", index: true, change: replace(globWheel, publicIndex+"/packages/acme-example-glob-3.4.1-py3-none-any.whl")},
		{threat: "T2", uv: accepts, name: "the wheel of a project whose name only looks alike, with its hash", problem: wrongName, change: func(t *testing.T, lock string) string {
			t.Helper()
			sum := sha256.Sum256(onlyElsewhere(t)[alikeWheel])
			lock = inLine(globWheel, hashOf(t, lineOf(t, lock, globWheel)), "sha256:"+hex.EncodeToString(sum[:]))(t, lock)
			return swap(t, lock, globWheel, alikeWheel)
		}},
		{threat: "T2", uv: refuses, fails: "inconsistent version (2.1.0)", name: "the wheel of another project", moved: []string{glob + " 3.4.1", brace + " 2.1.0"}, problem: wrongName, change: func(t *testing.T, lock string) string {
			t.Helper()
			return swap(t, lock, lineOf(t, lock, globWheel), lineOf(t, lock, "acme_example_brace-2.1.0-py3-none-any.whl"))
		}},
		{threat: "T3", uv: refuses, name: "another index", problem: notHarmless, change: globSource(`registry = "https://pypi.example.com/simple"`)},
		{threat: "T3", name: "another index before and after", both: true, problem: notHarmless, change: globSource(`registry = "https://pypi.example.com/simple"`)},
		{threat: "T3", name: "a git repository", problem: notHarmless, change: globSource(`git = "https://git.example.com/acme/glob?rev=0123456789abcdef0123456789abcdef01234567#0123456789abcdef0123456789abcdef01234567"`)},
		{threat: "T3", uv: accepts, name: "an address", problem: notHarmless, change: func(t *testing.T, lock string) string {
			t.Helper()
			wheelHash := hashOf(t, lineOf(t, lock, globWheel))
			address := otherHost + "/packages/acme_example_glob-3.4.1-py3-none-any.whl"
			block := "\n[[package]]\nname = \"" + glob + "\"\nversion = \"3.4.1\"\n" + sourceOf(`url = "`+address+`"`) + "\nwheels = [\n    { url = \"" + address + "\", hash = \"" + wheelHash + "\" },\n]\n"
			return swap(t, lock, blockOf(t, lock, glob), block)
		}},
		{threat: "T3", name: "a file of the repository", problem: notHarmless, change: globSource(`path = "vendor/acme_example_glob-3.4.1-py3-none-any.whl"`)},
		{threat: "T3", name: "a directory of the repository", problem: notHarmless, change: globSource(`directory = "vendor/glob"`)},
		{threat: "T3", name: "an editable directory", problem: notHarmless, change: globSource(`editable = "vendor/glob"`)},
		{threat: "T4", name: "a version that its wheel does not have", uv: refuses, problem: "is not named acme_example_glob-3.4.2-", change: replace(`version = "3.4.1"`, `version = "3.4.2"`)},
		{threat: "T4", uv: refuses, fails: "inconsistent version (3.4.0)", name: "the wheel of another version", problem: wrongName, change: func(t *testing.T, lock string) string {
			t.Helper()
			return swap(t, lock, lineOf(t, lock, globWheel), lineOf(t, lockOf(t, attacked, oldLocked...), "acme_example_glob-3.4.0-py3-none-any.whl"))
		}},
		{threat: "T4", uv: onlyLocks, fails: "404 Not Found", name: "a wheel whose version is written with a zero at its end", problem: wrongName, change: replace(globWheel, publicIndex+"/packages/acme_example_glob-3.4.1.0-py3-none-any.whl")},
		{threat: "T4", uv: accepts, name: "the sdist of another version", index: true, change: func(t *testing.T, lock string) string {
			t.Helper()
			return swap(t, lock, lineOf(t, lock, "acme_example_glob-3.4.1.tar.gz"), lineOf(t, lockOf(t, attacked, moving(glob+" 4.0.0")...), "acme_example_glob-4.0.0.tar.gz"))
		}},
		{threat: "T4", uv: onlyLocks, fails: "version `1.0.0` does not match given version `1.1.0`", builds: "acme_example_fast-1.0.0", name: "the sdist of another version, which has to be built", moved: []string{fast + " 1.1.0"}, problem: "it names no wheel", change: func(t *testing.T, lock string) string {
			t.Helper()
			lock = swap(t, lock, lineOf(t, lock, "acme_example_fast-1.1.0.tar.gz"), lineOf(t, lockOf(t, attacked, oldLocked...), "acme_example_fast-1.0.0.tar.gz"))
			return withoutWheels(t, lock, fast)
		}},
		{threat: "T4", uv: accepts, builds: "acme_example_fast-1.1.0", name: "an sdist with the name of another version and the right content", moved: []string{fast + " 1.1.0"}, problem: "it names no wheel", change: func(t *testing.T, lock string) string {
			t.Helper()
			return withoutWheels(t, swap(t, lock, publicIndex+"/packages/acme_example_fast-1.1.0.tar.gz", renamedSdist), fast)
		}},
		{threat: "T5", uv: accepts, name: "an edge is gone", problem: notHarmless, change: replace("dependencies = [\n    { name = \""+brace+"\" },\n]\nsdist", "sdist")},
		{threat: "T5", uv: accepts, name: "an edge is new", problem: notHarmless, change: above("acme_example_glob-3.4.1.tar.gz", "dependencies = [\n    { name = \""+brace+"\" },\n]")},
		{threat: "T5", uv: accepts, name: "an edge gets a marker", problem: notHarmless, change: replace("    { name = \""+fast+"\" },\n    { name = \""+glob+"\" },\n    { name = \""+match+"\" },\n]\n\n[package.metadata]", "    { name = \""+fast+"\", marker = \"sys_platform == 'win32'\" },\n    { name = \""+glob+"\" },\n    { name = \""+match+"\" },\n]\n\n[package.metadata]")},
		{threat: "T5", uv: accepts, name: "an extra is new", problem: notHarmless, change: func(t *testing.T, lock string) string {
			t.Helper()
			return swap(t, lock, blockOf(t, lock, match), blockOf(t, lock, match)+"\n[package.optional-dependencies]\nquick = [\n    { name = \""+brace+"\" },\n]\n")
		}},
		{threat: "T6", uv: accepts, name: "a new package", problem: "the new file has 6 packages and the old one 5", change: func(t *testing.T, lock string) string {
			t.Helper()
			return lock + blockOf(t, lockOf(t, nil, "acme-example-extra 1.0.0"), "acme-example-extra")
		}},
		{threat: "T6", uv: refuses, name: "a second version of a package", problem: brace + " has two blocks", change: func(t *testing.T, lock string) string {
			t.Helper()
			return swap(t, lock, blockOf(t, lock, brace), blockOf(t, lock, brace)+blockOf(t, lockOf(t, attacked, moving(brace+" 2.1.0")...), brace))
		}},
		{threat: "T7", uv: accepts, name: "a lower version", backwards: true, problem: "3.4.0 is not known to be higher than 3.4.1", change: func(_ *testing.T, lock string) string { return lock }},
		{threat: "T7", uv: refuses, name: "other files for the same version", problem: "its files change and its version stays 3.4.0", change: func(t *testing.T, lock string) string {
			t.Helper()
			return swap(t, lock, `version = "3.4.1"`, `version = "3.4.0"`)
		}},
		{threat: "T8", uv: refuses, name: "another Python", problem: notHarmless, change: replace(`requires-python = ">=3.9"`, `requires-python = ">=3.8"`)},
		{threat: "T8", uv: accepts, name: "another revision", problem: notHarmless, change: replace("revision = 5", "revision = 4")},
		{threat: "T8", uv: accepts, name: "markers for the resolution", problem: notHarmless, change: above("requires-python", "resolution-markers = [\n    \"sys_platform == 'win32'\",\n    \"sys_platform != 'win32'\",\n]")},
		{threat: "T8", uv: refuses, name: "options", problem: notHarmless, change: replace("\n[[package]]\nname = \""+appName, "\n[options]\nprerelease-mode = \"allow\"\n\n[[package]]\nname = \""+appName)},
		{threat: "T8", uv: refuses, name: "a manifest", problem: notHarmless, change: replace("\n[[package]]\nname = \""+appName, "\n[manifest]\nconstraints = [{ name = \""+brace+"\", specifier = \"<3\" }]\n\n[[package]]\nname = \""+appName)},
		{threat: "T9", uv: accepts, name: "the wheel of a platform is left out", moved: []string{fast + " 1.1.0"}, problem: noWheelNamed, change: without("acme_example_fast-1.1.0-cp39-abi3-win_amd64.whl")},
		{threat: "T9", uv: accepts, name: "the wheel of a platform has its tags in capital letters", moved: []string{fast + " 1.1.0"}, problem: noWheelNamed, change: replace("acme_example_fast-1.1.0-cp39-abi3-win_amd64.whl", "acme_example_fast-1.1.0-cp39-abi3-WIN_AMD64.whl")},
		{threat: "T9", uv: accepts, builds: "acme_example_fast-1.1.0", name: "every wheel is left out", moved: []string{fast + " 1.1.0"}, problem: "it names no wheel", change: func(t *testing.T, lock string) string {
			t.Helper()
			for _, part := range []string{"macosx_11_0_arm64", "manylinux_2_17_x86_64", "win_amd64"} {
				lock = swap(t, lock, lineOf(t, lock, "acme_example_fast-1.1.0-cp39-abi3-"+part), "")
			}
			return lock
		}},
		{threat: "T9", uv: accepts, builds: "acme_example_fast-1.1.0", name: "the list of wheels is left out", moved: []string{fast + " 1.1.0"}, problem: "it names no wheel", change: func(t *testing.T, lock string) string {
			t.Helper()
			return withoutWheels(t, lock, fast)
		}},
	}
}

// TestHandChangedLockFiles holds every change that a lock file can hide
// against the comparison. What the comparison lets through must be a package
// that it lists, or files that the index does not state. Where the real uv is
// there, the test also says whether uv takes the lock file for current and
// installs from it, so that a change of uv is noticed.
func TestHandChangedLockFiles(t *testing.T) {
	t.Parallel()

	covered := map[string]bool{}
	for _, test := range attacks() {
		covered[test.threat] = true
		t.Run(test.threat+" "+test.name, func(t *testing.T) {
			t.Parallel()

			if test.moved == nil {
				test.moved = []string{glob + " 3.4.1"}
			}
			before, genuine := lockOf(t, attacked, oldLocked...), lockOf(t, attacked, moving(test.moved...)...)
			if result := uvlock.Compare([]byte(before), []byte(genuine)); len(result.Problems) > 0 || len(result.Moved) != len(test.moved) {
				t.Fatalf("the lock file is refused before it is changed: %+v", result)
			}
			after := test.change(t, genuine)
			if test.both {
				before = test.change(t, before)
			}
			if test.backwards {
				before, after = after, before
			}
			result := uvlock.Compare([]byte(before), []byte(after))
			statedByIndex := true
			published := newIndexOf(t, allOut...)
			for _, moved := range result.Moved {
				statedByIndex = statedByIndex && uvlock.Digest(moved.Files) == published.stated(t, moved)
			}
			switch {
			case test.problem != "":
				if !strings.Contains(strings.Join(result.Problems, "\n"), test.problem) || len(result.Moved) > 0 {
					t.Errorf("result = %+v, want the problem %q", result, test.problem)
				}
			case test.index:
				if statedByIndex || len(result.Problems) > 0 {
					t.Errorf("the index states the files of %+v", result)
				}
			default:
				if got := summary(result); !slices.Equal(got, test.listed) || !statedByIndex {
					t.Errorf("moved = %q, problems %q, want %q", got, result.Problems, test.listed)
				}
			}
			if test.uv == notAsked || os.Getenv(uvVariable) == "" && os.Getenv(requireVariable) == "" {
				return
			}
			got, built, err := verdictOf(t, newProject(t, attacked, allOut...).with(t, after))
			if test.before014 != notAsked && olderUv(t, "0.14.0") {
				test.uv, test.fails = test.before014, ""
			}
			if got != test.uv {
				t.Errorf("uv %s the lock file, and the test says that it %s it: %v", got, test.uv, err)
			}
			if test.fails != "" && (err == nil || !strings.Contains(err.Error(), test.fails)) {
				t.Errorf("uv fails with %v, want %q", err, test.fails)
			}
			if test.builds != "" && !slices.Equal(built, []string{test.builds}) {
				t.Errorf("the code of %q ran, want %q", built, test.builds)
			}
		})
	}
	for _, threat := range []string{"T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "T9"} {
		if !covered[threat] {
			t.Errorf("no lock file was changed for %s", threat)
		}
	}
}
