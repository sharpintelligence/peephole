package uvlock_test

import (
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/uvlock"
)

type side int

const (
	newFile side = iota
	oldFile
	bothFiles
)

// pair returns the lock files of a change that moves glob and nothing else.
func pair(t *testing.T) (before, after string) {
	t.Helper()
	return lockOf(t, attacked, oldLocked...), lockOf(t, attacked, moving(glob+" 3.4.1")...)
}

func everywhere(old, replacement string) func(*testing.T, string) string {
	return func(_ *testing.T, lock string) string { return strings.ReplaceAll(lock, old, replacement) }
}

func once(old, replacement string) func(*testing.T, string) string {
	return func(t *testing.T, lock string) string {
		t.Helper()
		return swap(t, lock, old, replacement)
	}
}

func atEnd(text string) func(*testing.T, string) string {
	return func(_ *testing.T, lock string) string { return lock + text }
}

func inBlock(name string, change func(*testing.T, string) string) func(*testing.T, string) string {
	return func(t *testing.T, lock string) string {
		t.Helper()
		block := blockOf(t, lock, name)
		return swap(t, lock, block, change(t, block))
	}
}

const (
	fileOfTheTests = "services/api/uv.lock"
	rootBlock      = "\n[[package]]\nname = \"" + appName + "\"\n"
	globSdist      = "sdist = { url = \"https://pypi.org/packages/acme_example_glob-3.4.1.tar.gz\""
	braceWheel     = "    { url = \"https://pypi.org/packages/acme_example_brace-2.0.0-py3-none-any.whl\""
	otherIndex     = "\n[[package]]\nname = \"acme-example-inside\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.example.com/simple\" }\n" +
		"sdist = { url = \"https://pypi.example.com/files/acme_example_inside-1.0.0.tar.gz\", hash = \"sha256:" + otherHash + "\", size = 12 }\n" +
		"wheels = [\n    { url = \"https://pypi.example.com/files/acme_example_inside-1.0.0-py3-none-any.whl\", hash = \"sha256:" + otherHash + "\", size = 12 },\n]\n"
)

func TestLinesThatUvDoesNotWrite(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		side    side
		change  func(*testing.T, string) string
		problem string
	}{
		{"line ends of another system", bothFiles, everywhere("\n", "\r\n"), "old file, line 1: uv does not write a line like this"},
		{"line ends of another system in the new file", newFile, everywhere("\n", "\r\n"), "new file, line 1: uv does not write a line like this"},
		{"a comment", bothFiles, once("revision = 5\n", "revision = 5\n# reviewed\n"), "line 3: uv does not write a line like this"},
		{"a comment behind a line", newFile, once("revision = 5\n", "revision = 5 # reviewed\n"), "new file, line 2: uv does not write a line like this"},
		{"a text over several lines", bothFiles, once("revision = 5\n", "revision = 5\nnote = \"\"\"\n[[package]]\n\"\"\"\n"), "line 3: uv does not write a line like this"},
		{"a text with an escape", bothFiles, everywhere(`name = "acme-example-glob"`, `name = "acme-example-gl\u006fb"`), "the name of a package is not written in lower case with single hyphens"},
		{"a text between single quotes", bothFiles, once(`requires-python = ">=3.9"`, `requires-python = '>=3.9'`), "line 3: uv does not write a line like this"},
		{"a text with a letter of another alphabet", bothFiles, once(`requires-python = ">=3.9"`, `requires-python = ">=3.9é"`), "line 3: uv does not write a line like this"},
		{"a byte that is no text", bothFiles, once("revision = 5", "revision = 5\x00"), "line 2: uv does not write a line like this"},
		{"a number with a sign", bothFiles, once("revision = 5", "revision = +5"), "line 2: uv does not write a line like this"},
		{"a key with a dot", bothFiles, once("revision = 5", "package.revision = 5"), "line 2: uv does not write a line like this"},
		{"a tab", bothFiles, inBlock(brace, once(braceWheel, "\t"+strings.TrimSpace(braceWheel))), "(package acme-example-brace): uv does not write a list entry like this"},
		{"a space at the end of a line", bothFiles, once("revision = 5\n", "revision = 5 \n"), "line 2: uv does not write a line like this"},
		{"a name in another spelling", bothFiles, everywhere(`name = "acme-example-glob"`, `name = "Acme_Example.Glob"`), "the name of a package is not written in lower case with single hyphens"},
		{"a name with two hyphens", bothFiles, everywhere(`name = "acme-example-glob"`, `name = "acme--example-glob"`), "the name of a package is not written in lower case with single hyphens"},
		{"a block without a name", bothFiles, once("[[package]]\nname = \""+glob+"\"\n", "[[package]]\n"), "the name of a package is not written"},
		{"a block without a source", bothFiles, inBlock(brace, once(sourceOf(fromIndex)+"\n", "")), "a package starts with its name, its version and its source"},
		{"a block with its source above its version", bothFiles, inBlock(brace, once("version = \"2.0.0\"\n"+sourceOf(fromIndex)+"\n", sourceOf(fromIndex)+"\nversion = \"2.0.0\"\n")), "version is set twice"},
		{"a source that is a text", bothFiles, inBlock(brace, once(sourceOf(fromIndex), `source = "https://pypi.org/simple"`)), "a package starts with its name, its version and its source"},
		{"an empty line below the name", bothFiles, once("name = \""+brace+"\"\n", "name = \""+brace+"\"\n\n"), "a package starts with its name, its version and its source"},
		{"a block inside a block", bothFiles, once("[[package]]\nname = \""+brace+"\"\n", "[[package]]\n[[package]]\nname = \""+brace+"\"\n"), "the name of a package is not written"},
		{"a second version", bothFiles, inBlock(brace, once("wheels = [", "version = \"2.1.0\"\nwheels = [")), "version is set twice"},
		{"a second sdist", bothFiles, inBlock(brace, func(t *testing.T, block string) string {
			t.Helper()
			line := lineOf(t, block, "sdist = ")
			return swap(t, block, line, line+line)
		}), "sdist is set twice"},
		{"a second list of wheels", bothFiles, inBlock(brace, atEnd("wheels = [\n]\n")), "wheels is set twice"},
		{"the same key twice above the blocks", bothFiles, once("revision = 5\n", "revision = 5\nrevision = 6\n"), "revision is set twice"},
		{"wheels on one line", bothFiles, inBlock("acme-example-fast", atEnd("wheels = []\n")), "wheels is set twice"},
		{"wheels on one line and no others", bothFiles, inBlock(brace, func(t *testing.T, block string) string {
			t.Helper()
			kept, _, _ := strings.Cut(block, "wheels = [\n")
			return kept + "wheels = []\n"
		}), "the wheels are not a list over several lines"},
		{"a table of the files", bothFiles, inBlock(brace, atEnd("\n[package.sdist]\nurl = \"https://files.example.com/brace.tar.gz\"\n")), "uv does not write the table [package.sdist] here"},
		{"a list of tables", bothFiles, inBlock(brace, atEnd("\n[[package.wheels]]\nurl = \"https://files.example.com/brace.whl\"\n")), "uv does not write the table [[package.wheels]] here"},
		{"a table of a package above the blocks", bothFiles, once(rootBlock, "\n[package.metadata]\n"+rootBlock), "uv does not write the table [package.metadata] here"},
		{"options below a block", bothFiles, atEnd("\n[options]\nprerelease-mode = \"allow\"\n"), "uv does not write the table [options] here"},
		{"a list that does not end", bothFiles, func(_ *testing.T, lock string) string { return strings.TrimSuffix(lock, "]\n") }, "the file ends inside a list or at the head of a package"},
		{"a file that ends with the head of a block", bothFiles, atEnd("\n[[package]]"), "the file ends inside a list or at the head of a package"},
		{"a list inside a list", bothFiles, inBlock(brace, once(braceWheel, "    [\n"+braceWheel)), "uv does not write a list entry like this"},
		{"a block that is moved elsewhere", newFile, func(t *testing.T, lock string) string {
			t.Helper()
			first, second := blockOf(t, lock, brace), blockOf(t, lock, fast)
			return swap(t, lock, first+second, second+first)
		}, "block 2 is acme-example-fast and was acme-example-brace"},
		{"a block that is gone", newFile, inBlock(brace, func(*testing.T, string) string { return "" }), "block 2 is acme-example-fast and was acme-example-brace"},
		{"the last block is gone", newFile, inBlock(match, func(*testing.T, string) string { return "" }), "the new file has 4 packages and the old one 5"},
		{"a version with a zero in front", newFile, everywhere("3.4.1", "3.04.1"), "3.4.0 or 3.04.1 is not a version of plain numbers"},
		{"a version before a release", newFile, everywhere("3.4.1", "3.4.1rc1"), "3.4.0 or 3.4.1rc1 is not a version of plain numbers"},
		{"a version after a release", newFile, everywhere("3.4.1", "3.4.0.post1"), "3.4.0 or 3.4.0.post1 is not a version of plain numbers"},
		{"a version of its own build", newFile, everywhere("3.4.1", "3.4.1+acme"), "is not written as uv writes a file of pypi.org"},
		{"a version with an epoch", newFile, once(`version = "3.4.1"`, `version = "1!3.4.1"`), "3.4.0 or 1!3.4.1 is not a version of plain numbers"},
		{"a version of five numbers", newFile, everywhere("3.4.1", "3.4.0.0.1"), "3.4.0 or 3.4.0.0.1 is not a version of plain numbers"},
		{"a version with more numbers", newFile, everywhere("3.4.1", "3.4.0.1"), "3.4.0.1 is not known to be higher than 3.4.0"},
		{"an old version that is no plain number", oldFile, everywhere("3.4.0", "3.4.0.dev1"), "3.4.0.dev1 or 3.4.1 is not a version of plain numbers"},
		{"a package without a version", newFile, inBlock(glob, once("version = \"3.4.1\"\n", "")), "new file, line 41 (package acme-example-glob): it has no version"},
		{"an sdist below the wheels", newFile, inBlock(glob, func(t *testing.T, block string) string {
			t.Helper()
			line := lineOf(t, block, globSdist)
			return swap(t, block, line, "") + line
		}), "its sdist is not written directly above its wheels"},
		{"an sdist above the edges", newFile, inBlock(match, func(t *testing.T, block string) string {
			t.Helper()
			line := lineOf(t, block, "sdist = ")
			return swap(t, swap(t, block, line, ""), "dependencies = [", swap(t, line, ", upload-time", "0, upload-time")+"dependencies = [")
		}), "its sdist is not written directly above its wheels"},
		{"a file with another key", newFile, inLine(globWheel, `, upload-time`, `, yanked = "no", upload-time`), "a file is not written as uv writes a file of pypi.org"},
		{"a file without its upload time", newFile, inLine(globWheel, `, upload-time = "2026-03-01T09:30:15.123Z" }`, ` }`), "a file is not written as uv writes a file of pypi.org"},
		{"an upload time with a zero at its end", newFile, inLine(globWheel, `15.123Z"`, `15.120Z"`), "a file is not written as uv writes a file of pypi.org"},
		{"an upload time in another zone", newFile, inLine(globWheel, `15.123Z"`, `15.123+01:00"`), "a file is not written as uv writes a file of pypi.org"},
		{"a hash of another kind", newFile, func(t *testing.T, lock string) string {
			t.Helper()
			hash := hashOf(t, lineOf(t, lock, globWheel))
			return inLine(globWheel, hash, "md5:"+hash[len(hash)-32:])(t, lock)
		}, "a file is not written as uv writes a file of pypi.org"},
		{"an address with a question", newFile, inBlock(glob, once(`py3-none-any.whl"`, `py3-none-any.whl?acme_example_glob-3.4.1-py3-none-any.whl"`)), "a file is not written as uv writes a file of pypi.org"},
		{"an address that ends with a slash", newFile, inLine(globWheel, `py3-none-any.whl"`, `py3-none-any.whl/"`), "a file is not written as uv writes a file of pypi.org"},
		{"an address that ends with two slashes", newFile, inLine(globWheel, `py3-none-any.whl"`, `py3-none-any.whl//"`), "a file is not written as uv writes a file of pypi.org"},
		{"an address with an empty part", newFile, inLine(globWheel, `/packages/`, `/packages//`), "a file is not written as uv writes a file of pypi.org"},
		{"an address that steps up", newFile, inLine(globWheel, `/packages/`, `/packages/acme.exe/../`), "a file is not written as uv writes a file of pypi.org"},
		{"an address of a host alone", newFile, inLine(globWheel, globWheel, "https://acme_example_glob-3.4.1-py3-none-any.whl"), "a file is not written as uv writes a file of pypi.org"},
		{"an sdist whose address ends with a slash", newFile, inLine(globSdist, `.tar.gz"`, `.tar.gz/"`), "a file is not written as uv writes a file of pypi.org"},
		{"an sdist in the list of wheels", newFile, inBlock(glob, once("acme_example_glob-3.4.1-py3-none-any.whl", "acme_example_glob-3.4.1-py3-none-any.tar.gz")), "is not named acme_example_glob-3.4.1- and its tags"},
		{"two wheels for the same tags", newFile, inBlock(glob, func(t *testing.T, block string) string {
			t.Helper()
			line := lineOf(t, block, "py3-none-any.whl")
			return swap(t, block, line, line+strings.Replace(line, "/packages/", "/other/", 1))
		}), "two wheels are for py3-none-any"},
		{"an empty line at the end", newFile, atEnd("\n"), "new file, line 62 (package acme-example-match): only the version, the sdist and the wheels of a package from pypi.org may differ, and this line is new"},
		{"no line end at the end", newFile, func(_ *testing.T, lock string) string { return strings.TrimSuffix(lock, "\n") }, `and the line "" at its end is gone`},
		{"a change in a package from another index", newFile, func(_ *testing.T, lock string) string {
			return lock + strings.ReplaceAll(otherIndex, "1.0.0", "1.0.1")
		}, "(package acme-example-inside): only the version, the sdist and the wheels of a package from pypi.org may differ"},
		{"a file that is too large", newFile, atEnd(strings.Repeat("\n", uvlock.MaxBytes)), "the lock file is larger than 8388608 bytes"},
		{"an old file that is too large", oldFile, atEnd(strings.Repeat("\n", uvlock.MaxBytes)), "the lock file is larger than 8388608 bytes"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			before, after := pair(t)
			if test.name == "a change in a package from another index" {
				before += otherIndex
			}
			if test.side != newFile {
				before = test.change(t, before)
			}
			if test.side != oldFile {
				after = test.change(t, after)
			}
			result := uvlock.Compare([]byte(before), []byte(after))
			if !strings.Contains(strings.Join(result.Problems, "\n"), test.problem) || len(result.Moved) > 0 {
				t.Errorf("result = %+v, want the problem %q", result, test.problem)
			}
		})
	}
}

func TestLinesThatUvWrites(t *testing.T) {
	t.Parallel()

	rootWith := func(text string) func(*testing.T, string) string { return inBlock(appName, atEnd(text)) }
	tests := []struct {
		name   string
		change func(*testing.T, string) string
		want   string
	}{
		{"nothing else", func(_ *testing.T, lock string) string { return lock }, globMoves},
		{"markers for the resolution", once("revision = 5\n", "revision = 5\nresolution-markers = [\n    \"sys_platform == 'win32'\",\n    \"sys_platform != 'win32'\",\n]\n"), globMoves},
		{"options and a manifest", once(rootBlock, "\n[options]\nexclude-newer = \"2026-05-01T00:00:00Z\"\n\n[options.exclude-newer-package]\nacme-example-glob = \"2026-06-01T00:00:00Z\"\n\n[manifest]\nmembers = [\n    \"acme-example-app\",\n]\nconstraints = [{ name = \"acme-example-brace\", specifier = \"<3\" }]\n"+rootBlock), globMoves},
		{"extras and groups of the project", rootWith("provides-extras = [\"quick\"]\n\n[package.metadata.requires-dev]\ndev = [{ name = \"acme-example-brace\", specifier = \">=2\" }]\nempty = []\n\n[package.optional-dependencies]\nquick = [\n    { name = \"acme-example-fast\", extra = [\"simd\", \"wide\"], marker = \"sys_platform == 'linux'\" },\n]\n\n[package.dev-dependencies]\ndev = [\n    { name = \"acme-example-brace\" },\n]\n"), globMoves},
		{"a package from another index", atEnd(otherIndex), globMoves},
		{"a package from a git repository", atEnd("\n[[package]]\nname = \"acme-example-inside\"\nversion = \"1.0.0\"\nsource = { git = \"https://git.example.com/acme/inside?rev=0123456#0123456789abcdef0123456789abcdef01234567\" }\n"), globMoves},
		{"a member without a version", atEnd("\n[[package]]\nname = \"acme-example-member\"\nsource = { editable = \"packages/member\" }\ndependencies = [\n    { name = \"acme-example-inside\", version = \"1.0.0\", source = { registry = \"https://pypi.example.com/simple\" } },\n]\n\n[package.metadata]\nrequires-dist = [{ name = \"acme-example-inside\", editable = \"packages/inside\" }]\n"), globMoves},
		{"a package without wheels that stays", atEnd(strings.Split(otherIndex, "wheels = [")[0]), globMoves},
		{"the project names the package for a group only", func(t *testing.T, lock string) string {
			t.Helper()
			return rootWith("\n[package.dev-dependencies]\ndev = [\n    { name = \"acme-example-glob\" },\n]\n")(t, swap(t, lock, "    { name = \"acme-example-glob\" },\n    { name = \"acme-example-match\" },\n]\n\n[package.metadata]", "    { name = \"acme-example-match\" },\n]\n\n[package.metadata]"))
		}, globMoves},
		{"only the requirements of the project name the package", once("    { name = \"acme-example-glob\" },\n    { name = \"acme-example-match\" },\n]\n\n[package.metadata]", "    { name = \"acme-example-match\" },\n]\n\n[package.metadata]"), "glob 3.4.0->3.4.1"},
		{"only another package names it", func(t *testing.T, lock string) string {
			t.Helper()
			lock = swap(t, lock, "    { name = \"acme-example-glob\" },\n    { name = \"acme-example-match\" },\n]\n\n[package.metadata]", "    { name = \"acme-example-match\" },\n]\n\n[package.metadata]")
			return inBlock(fast, once("sdist = ", "dependencies = [{ name = \"acme-example-glob\" }]\nsdist = "))(t, lock)
		}, "glob 3.4.0->3.4.1"},
		{"a package without an sdist", inBlock(glob, func(t *testing.T, block string) string {
			t.Helper()
			return swap(t, block, lineOf(t, block, "sdist = "), "")
		}), globMoves},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			before, after := pair(t)
			before, after = test.change(t, before), test.change(t, after)
			result := uvlock.Compare([]byte(before), []byte(after))
			if got := summary(result); len(result.Problems) > 0 || !slices.Equal(got, []string{test.want}) {
				t.Errorf("moved = %q, problems %q, want %q", got, result.Problems, test.want)
			}
		})
	}
}

// TestWheelNames spells the name and the version in the file name of the
// wheel of glob in other ways. A name that pypi.org takes for the same
// project is accepted, and what is accepted names that very file, so that the
// index is asked about it. Everything else needs a person.
func TestWheelNames(t *testing.T) {
	t.Parallel()

	const (
		written  = "acme_example_glob-3.4.1-py3-none-any.whl"
		notNamed = " is not named acme_example_glob-3.4.1- and its tags, with the name in any case and any of - _ . between its words"
	)
	tests := []struct {
		name    string
		wheel   string
		second  string
		problem string
	}{
		{name: "capital letters", wheel: "Acme_Example_Glob-3.4.1-py3-none-any.whl"},
		{name: "only capital letters", wheel: "ACME_EXAMPLE_GLOB-3.4.1-py3-none-any.whl"},
		{name: "dots", wheel: "acme.example.glob-3.4.1-py3-none-any.whl"},
		{name: "hyphens", wheel: "acme-example-glob-3.4.1-py3-none-any.whl"},
		{name: "a run of separators", wheel: "Acme.-_Example__Glob-3.4.1-py3-none-any.whl"},
		{name: "a letter that only looks alike", wheel: "acme_example_g1ob-3.4.1-py3-none-any.whl", problem: notNamed},
		{name: "two words written as one", wheel: "acme_exampleglob-3.4.1-py3-none-any.whl", problem: notNamed},
		{name: "a word that is cut in two", wheel: "acme_exam_ple_glob-3.4.1-py3-none-any.whl", problem: notNamed},
		{name: "a separator in front", wheel: "_acme_example_glob-3.4.1-py3-none-any.whl", problem: notNamed},
		{name: "a separator behind the name", wheel: "acme_example_glob_-3.4.1-py3-none-any.whl", problem: notNamed},
		{name: "another separator", wheel: "acme+example+glob-3.4.1-py3-none-any.whl", problem: "a file is not written as uv writes a file of pypi.org"},
		{name: "another project whose name starts the same", wheel: "acme_example_glob_extra-3.4.1-py3-none-any.whl", problem: notNamed},
		{name: "another project whose name ends the same", wheel: "more_acme_example_glob-3.4.1-py3-none-any.whl", problem: notNamed},
		{name: "another project", wheel: "acme_example_brace-3.4.1-py3-none-any.whl", problem: notNamed},
		{name: "another project whose name is the start", wheel: "acme_example-3.4.1-py3-none-any.whl", problem: notNamed},
		{name: "the name alone", wheel: "acme_example_glob.whl", problem: notNamed},
		{name: "another version", wheel: "Acme_Example_Glob-3.4.0-py3-none-any.whl", problem: notNamed},
		{name: "a version that starts the same", wheel: "Acme_Example_Glob-3.4.10-py3-none-any.whl", problem: notNamed},
		{name: "a version with a zero at its end", wheel: "acme_example_glob-3.4.1.0-py3-none-any.whl", problem: notNamed},
		{name: "a version with a zero in front", wheel: "acme_example_glob-3.04.1-py3-none-any.whl", problem: notNamed},
		{name: "a version with a letter in front", wheel: "acme_example_glob-v3.4.1-py3-none-any.whl", problem: notNamed},
		{name: "a version behind a dot", wheel: "acme_example_glob.3.4.1-py3-none-any.whl", problem: notNamed},
		{name: "a version behind an underscore", wheel: "acme_example_glob_3.4.1-py3-none-any.whl", problem: notNamed},
		{name: "tags behind an underscore", wheel: "acme_example_glob-3.4.1_py3-none-any.whl", problem: notNamed},
		{name: "an ending in capital letters", wheel: "acme_example_glob-3.4.1-py3-none-any.WHL", problem: notNamed},
		{name: "a build number in front of the tags", wheel: "acme_example_glob-3.4.1-2-py3-none-any.whl", problem: "the old version has a wheel for py3-none-any and the new block names none"},
		{name: "tags in capital letters", wheel: "acme_example_glob-3.4.1-PY3-none-any.whl", problem: "the old version has a wheel for py3-none-any and the new block names none"},
		{name: "a second wheel for the same tags", wheel: written, second: "Acme_Example_Glob-3.4.1-py3-none-any.whl", problem: "two wheels are for py3-none-any"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			before, after := pair(t)
			respelled := inBlock(glob, func(t *testing.T, block string) string {
				t.Helper()
				line := lineOf(t, block, written)
				changed := swap(t, line, written, test.wheel)
				if test.second != "" {
					changed += swap(t, line, written, test.second)
				}
				return swap(t, block, line, changed)
			})(t, after)
			result := uvlock.Compare([]byte(before), []byte(respelled))
			if test.problem != "" {
				if !strings.Contains(strings.Join(result.Problems, "\n"), test.problem) || len(result.Moved) > 0 {
					t.Errorf("result = %+v, want the problem %q", result, test.problem)
				}
				return
			}
			if len(result.Problems) > 0 || !slices.Equal(summary(result), []string{globMoves}) || !slices.Contains(result.Moved[0].Update(fileOfTheTests).LockedFiles, publicIndex+"/packages/"+test.wheel) {
				t.Errorf("result = %+v, want glob to move with the wheel %s", result, test.wheel)
			}
		})
	}
}

// TestWheelNamesOfTheOldBlock holds the old block to the same rule, and
// compares its tags with those of the new one under any accepted spelling.
func TestWheelNamesOfTheOldBlock(t *testing.T) {
	t.Parallel()

	const written = "acme_example_fast-1.0.0-cp39-abi3-win_amd64.whl"
	for name, test := range map[string]struct {
		wheel   string
		problem string
	}{
		"capital letters and a dot":      {wheel: "Acme.Example_Fast-1.0.0-cp39-abi3-win_amd64.whl"},
		"another project":                {wheel: "Acme.Example_Faster-1.0.0-cp39-abi3-win_amd64.whl", problem: "the wheel Acme.Example_Faster-1.0.0-cp39-abi3-win_amd64.whl is not named acme_example_fast-1.0.0- and its tags"},
		"another version":                {wheel: "Acme.Example_Fast-1.0-cp39-abi3-win_amd64.whl", problem: "the wheel Acme.Example_Fast-1.0-cp39-abi3-win_amd64.whl is not named acme_example_fast-1.0.0- and its tags"},
		"tags the new block has not":     {wheel: "Acme.Example_Fast-1.0.0-cp39-abi3-win_arm64.whl", problem: "the old version has a wheel for cp39-abi3-win_arm64 and the new block names none"},
		"tags that differ in their case": {wheel: "Acme.Example_Fast-1.0.0-cp39-abi3-Win_amd64.whl", problem: "the old version has a wheel for cp39-abi3-Win_amd64 and the new block names none"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before, after := lockOf(t, attacked, oldLocked...), lockOf(t, attacked, moving(fast+" 1.1.0")...)
			result := uvlock.Compare([]byte(swap(t, before, written, test.wheel)), []byte(after))
			switch {
			case test.problem != "":
				if !strings.Contains(strings.Join(result.Problems, "\n"), test.problem) || len(result.Moved) > 0 {
					t.Errorf("result = %+v, want the problem %q", result, test.problem)
				}
			case len(result.Problems) > 0 || !slices.Equal(summary(result), []string{"fast 1.0.0->1.1.0 direct"}):
				t.Errorf("result = %+v, want fast to move", result)
			}
		})
	}
}

func TestSdistComesOrGoes(t *testing.T) {
	t.Parallel()

	before, after := pair(t)
	withoutSdist := func(lock string) string {
		return inBlock(glob, func(t *testing.T, block string) string {
			t.Helper()
			return swap(t, block, lineOf(t, block, "sdist = "), "")
		})(t, lock)
	}
	for name, changed := range map[string][2]string{"comes": {withoutSdist(before), after}, "goes": {before, withoutSdist(after)}} {
		result := uvlock.Compare([]byte(changed[0]), []byte(changed[1]))
		if got := summary(result); len(result.Problems) > 0 || !slices.Equal(got, []string{globMoves}) {
			t.Errorf("an sdist %s: moved = %q, problems %q", name, got, result.Problems)
		}
	}
}

func TestNothingMoves(t *testing.T) {
	t.Parallel()

	before, _ := pair(t)
	for name, lock := range map[string]string{"the same file": before, "empty files": "", "only the top": "version = 1\n"} {
		if result := uvlock.Compare([]byte(lock), []byte(lock)); len(result.Moved) > 0 || len(result.Problems) > 0 {
			t.Errorf("%s: result = %+v", name, result)
		}
	}
}

// many returns lock files in which so many packages move.
func many(t *testing.T, count int) (before, after string) {
	t.Helper()
	before, after = pair(t)
	old, moved := blockOf(t, before, glob), blockOf(t, after, glob)
	for number := 1; number < count; number++ {
		renamed := func(block string) string {
			return strings.ReplaceAll(block, "glob", fmt.Sprintf("glob%02d", number))
		}
		before, after = swap(t, before, "\n[[package]]\nname = \""+match, renamed(old)+"\n[[package]]\nname = \""+match), swap(t, after, "\n[[package]]\nname = \""+match, renamed(moved)+"\n[[package]]\nname = \""+match)
	}
	return before, after
}

func TestManyPackagesMove(t *testing.T) {
	t.Parallel()

	before, after := many(t, uvlock.MaxMoved)
	if result := uvlock.Compare([]byte(before), []byte(after)); len(result.Moved) != uvlock.MaxMoved || len(result.Problems) > 0 {
		t.Errorf("%d packages move: result = %+v", uvlock.MaxMoved, result)
	}
	before, after = many(t, uvlock.MaxMoved+1)
	result := uvlock.Compare([]byte(before), []byte(after))
	if want := []string{"21 packages move, more than the 20 that are compared"}; !slices.Equal(result.Problems, want) || len(result.Moved) > 0 {
		t.Errorf("result = %+v, want the problem %q", result, want)
	}
}

func TestManyProblems(t *testing.T) {
	t.Parallel()

	before, after := pair(t)
	otherEnds := func(lock string) string { return strings.ReplaceAll(lock, "\n", "\r\n") }
	unfinished := "wheels = [\n" + strings.Repeat("?\n", 12)
	for name, changed := range map[string][2]string{
		"the new file":             {before, otherEnds(after)},
		"both files":               {otherEnds(before), otherEnds(after)},
		"a list that does not end": {before, unfinished},
	} {
		if result := uvlock.Compare([]byte(changed[0]), []byte(changed[1])); len(result.Problems) != 10 || len(result.Moved) > 0 {
			t.Errorf("%s: %d problems are reported: %q", name, len(result.Problems), result.Problems)
		}
	}
}

func TestLongProblems(t *testing.T) {
	t.Parallel()

	before, after := pair(t)
	long := strings.Repeat("é", 1<<20)
	tests := []struct {
		name   string
		side   side
		change func(*testing.T, string) string
		start  string
	}{
		{"a long table", bothFiles, atEnd("[" + long + "\n"), "old file, line 61 (package acme-example-match): uv does not write the table [éé"},
		{"a long version", newFile, inBlock(glob, once(`version = "3.4.1"`, `version = "`+strings.Repeat("@", 1<<20)+`"`)), "new file, line 41 (package acme-example-glob): 3.4.0 or @@"},
		{"a long line that changes", oldFile, once("revision = 5", `revision = "`+strings.Repeat("@", 1<<20)+`"`), `new file, line 2: only the version, the sdist and the wheels of a package from pypi.org may differ, and this line was "revision = \"@@`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			old, next := before, after
			if test.side != newFile {
				old = test.change(t, old)
			}
			if test.side != oldFile {
				next = test.change(t, next)
			}
			result := uvlock.Compare([]byte(old), []byte(next))
			if len(result.Problems) == 0 || len(result.Moved) > 0 {
				t.Fatalf("result = %+v, want a problem", result)
			}
			for _, problem := range result.Problems {
				if len(problem) > 410 || !utf8.ValidString(problem) {
					t.Errorf("a problem of %d bytes is reported", len(problem))
				}
			}
			if first := result.Problems[0]; !strings.HasPrefix(first, test.start) || !strings.HasSuffix(first, "…") {
				t.Errorf("problem = %.200q, want it to start with %q and to be cut", first, test.start)
			}
		})
	}
}

func TestReads(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]bool{"uv.lock": true, "services/api/uv.lock": true, "uv.lock.bak": false, "UV.lock": false, "uv.lock/pyproject.toml": false, "pyproject.toml": false, "": false} {
		if got := uvlock.Reads(path); got != want {
			t.Errorf("Reads(%q) = %t, want %t", path, got, want)
		}
	}
}

func TestDigest(t *testing.T) {
	t.Parallel()

	first := uvlock.File{URL: "https://pypi.org/packages/a.whl", SHA256: otherHash, Size: 12, UploadTime: "2026-03-01T09:30:15.123Z", Wheel: true}
	second := uvlock.File{URL: "https://pypi.org/packages/a.tar.gz", SHA256: otherHash, Size: 13, UploadTime: "2026-03-01T09:30:15Z"}
	digest := uvlock.Digest([]uvlock.File{first, second})
	if other := uvlock.Digest([]uvlock.File{second, first}); other != digest || !strings.HasPrefix(digest, "sha256:") || len(digest) != 71 {
		t.Errorf("the digest depends on the order or is no digest: %s, %s", digest, other)
	}
	changes := map[string]func(*uvlock.File){
		"address": func(file *uvlock.File) { file.URL += "l" }, "hash": func(file *uvlock.File) { file.SHA256 = strings.Repeat("0", 64) },
		"size": func(file *uvlock.File) { file.Size++ }, "upload time": func(file *uvlock.File) { file.UploadTime = "" }, "kind": func(file *uvlock.File) { file.Wheel = false },
	}
	for name, change := range changes {
		changed := first
		change(&changed)
		if uvlock.Digest([]uvlock.File{changed, second}) == digest {
			t.Errorf("the digest does not depend on the %s", name)
		}
	}
	if uvlock.Digest([]uvlock.File{first}) == digest || uvlock.Digest(nil) == digest {
		t.Error("the digest does not depend on the number of files")
	}
}

func TestMovedPackagesThatDependOnEachOther(t *testing.T) {
	t.Parallel()

	before := lockOf(t, attacked, oldLocked...)
	after := lockOf(t, attacked, moving(match+" 1.0.1", brace+" 2.1.0")...)
	result := uvlock.Compare([]byte(before), []byte(after))
	if want := []string{"brace 2.0.0->2.1.0", "match 1.0.0->1.0.1 direct requires brace"}; !slices.Equal(summary(result), want) || len(result.Problems) > 0 {
		t.Errorf("moved = %q, problems %q, want %q", summary(result), result.Problems, want)
	}
}

func identity(result uvlock.Result) string {
	var text strings.Builder
	for _, moved := range result.Moved {
		_, _ = fmt.Fprintln(&text, moved.Name, moved.OldVersion, moved.NewVersion, uvlock.Digest(moved.Files))
	}
	return text.String()
}

// TestEveryByteCounts changes, removes and doubles each byte of an accepted
// lock file. Whatever is still accepted differs in the version or in a file of
// the package that moves, so the index is asked about exactly what changed.
func TestEveryByteCounts(t *testing.T) {
	t.Parallel()

	small := []string{glob, brace}
	before, after := lockOf(t, small, glob+" 3.4.0", brace+" 2.0.0"), lockOf(t, small, glob+" 3.4.1", brace+" 2.0.0")
	genuine := uvlock.Compare([]byte(before), []byte(after))
	if len(genuine.Problems) > 0 {
		t.Fatal(genuine.Problems)
	}
	mayDiffer := make([]bool, len(after))
	block := blockOf(t, after, glob)
	offset := strings.Index(after, block)
	for line := range strings.Lines(block) {
		for _, start := range []string{"version = ", "sdist = ", "    { url = "} {
			for at := range line {
				mayDiffer[offset+at] = mayDiffer[offset+at] || strings.HasPrefix(line, start)
			}
		}
		offset += len(line)
	}
	const parts = 8
	var accepted atomic.Int64
	t.Cleanup(func() {
		if accepted.Load() == 0 {
			t.Error("no change was accepted, so the test shows nothing")
		}
	})
	for part := range parts {
		t.Run(fmt.Sprintf("part %d", part), func(t *testing.T) {
			t.Parallel()

			for at := part; at < len(after); at += parts {
				changes := []string{after[:at] + after[at+1:], after[:at] + after[at:at+1] + after[at:]}
				for _, other := range []byte("x7 \n\"") {
					if other != after[at] {
						changes = append(changes, after[:at]+string(other)+after[at+1:])
					}
				}
				for _, changed := range changes {
					result := uvlock.Compare([]byte(before), []byte(changed))
					if len(result.Problems) > 0 {
						continue
					}
					accepted.Add(1)
					if !mayDiffer[at] || identity(result) == identity(genuine) {
						t.Errorf("a change of byte %d is accepted as %s%s", at, identity(result), changed)
					}
				}
			}
		})
	}
}

func TestTheOrderOfWheelTagsSaysNothing(t *testing.T) {
	t.Parallel()

	const tags = "cp39-abi3-win_amd64.whl"
	for name, test := range map[string]struct{ had, has, problem string }{
		"platforms in another order":    {had: "cp39-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", has: "cp39-abi3-manylinux2014_x86_64.manylinux_2_17_x86_64.whl"},
		"interpreters in another order": {had: "py2.py3-none-any.whl", has: "py3.py2-none-any.whl"},
		"one platform fewer": {
			had: "cp39-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", has: "cp39-abi3-manylinux_2_17_x86_64.whl",
			problem: "the old version has a wheel for cp39-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64 and the new block names none",
		},
		"another platform": {
			had: "cp39-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", has: "cp39-abi3-manylinux2014_x86_64.manylinux_2_28_x86_64.whl",
			problem: "the old version has a wheel for cp39-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64 and the new block names none",
		},
		"another build number":               {had: "1.2-py3-none-any.whl", has: "2.1-py3-none-any.whl", problem: "the old version has a wheel for 1.2-py3-none-any and the new block names none"},
		"interpreter and platform exchanged": {had: "a.b-none-c.whl", has: "c-none-a.b.whl", problem: "the old version has a wheel for a.b-none-c and the new block names none"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before, after := lockOf(t, attacked, oldLocked...), lockOf(t, attacked, moving(fast+" 1.1.0")...)
			before = swap(t, before, "acme_example_fast-1.0.0-"+tags, "acme_example_fast-1.0.0-"+test.had)
			after = swap(t, after, "acme_example_fast-1.1.0-"+tags, "acme_example_fast-1.1.0-"+test.has)
			result := uvlock.Compare([]byte(before), []byte(after))
			if test.problem == "" {
				if len(result.Problems) > 0 || !slices.Equal(summary(result), []string{"fast 1.0.0->1.1.0 direct"}) {
					t.Errorf("result = %+v, want fast to move", result)
				}
				return
			}
			if !strings.Contains(strings.Join(result.Problems, "\n"), test.problem) || len(result.Moved) > 0 {
				t.Errorf("result = %+v, want the problem %q", result, test.problem)
			}
		})
	}
}
