// Package uvlock compares two versions of a uv.lock file as text. It lists
// the packages that moved to a higher version when nothing else changed, and
// says what else changed otherwise. It never asks an index, and it is no TOML
// reader: a line that uv does not write is a problem.
package uvlock

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

// Limits beyond which a person is needed.
const (
	MaxBytes = 8 << 20
	MaxMoved = 20
)

const (
	fileName          = "uv.lock"
	registrySource    = `source = { registry = "https://pypi.org/simple" }`
	wheelSuffix       = ".whl"
	compatibilityTags = 3

	nameSeparator    = "-"
	fileSeparators   = "-_."
	versionSeparator = "-"
)

// File is a file that a block names, as the lock file writes it.
type File struct {
	URL        string
	SHA256     string
	Size       int64
	UploadTime string
	Wheel      bool
}

// Package is a package of pypi.org that moved to a higher version while
// nothing but its version and its files changed. Files are those of the new
// block. Direct and Requires are advice read from the unchanged edges: whether
// the project itself names the package, and which other moved packages it
// depends on. Raised says that the project now asks for the new version in its
// pyproject.toml.
type Package struct {
	Name       string
	OldVersion string
	NewVersion string
	Files      []File
	Direct     bool
	Requires   []string
	Raised     bool
}

// Update describes the package as an update of the lock file at a path. Its
// digest stands for everything the new block says about its files, and
// LockedFiles are their addresses, so that the index can be asked about
// exactly these.
func (p Package) Update(path string) facts.Update {
	update := facts.Update{
		Datasource: facts.PyPI, Package: p.Name, OldVersion: p.OldVersion, NewVersion: p.NewVersion,
		NewDigest: Digest(p.Files), Kind: version.Classify(p.OldVersion, p.NewVersion),
		Files: []string{path}, Indirect: !p.Direct, Requires: slices.Clone(p.Requires),
	}
	for _, file := range p.Files {
		update.LockedFiles = append(update.LockedFiles, file.URL)
	}
	return update
}

// Result is what a comparison found. Moved is empty when there is a problem.
// Problems repeat text of both files, which a stranger may have written: at
// most ten of them, each cut to a few hundred bytes and none of them escaped.
type Result struct {
	Moved    []Package
	Problems []string
}

// Reads reports whether the package reads a file of this name.
func Reads(filePath string) bool {
	return path.Base(filePath) == fileName
}

// Digest names a set of files by everything the lock file and the index say
// about each of them, in any order.
func Digest(files []File) string {
	var lines []string
	for _, file := range files {
		lines = append(lines, fmt.Sprintf("%q %q %d %q %t\n", file.URL, file.SHA256, file.Size, file.UploadTime, file.Wheel))
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Compare lists the packages that moved between two versions of a lock file.
// A package may move only inside a block whose name and whose source, pypi.org,
// stay the same, and only its version, its sdist and its wheels may differ:
// with those taken out, both texts must be equal byte for byte.
func Compare(before, after []byte) Result {
	return compare(before, after, nil)
}

// CompareWithProject is Compare for a change of the pyproject.toml beside the
// lock file as well. That file may only raise the versions in requirements, and
// the lock file has to say the same about the project.
func CompareWithProject(before, after []byte, project Project) Result {
	raises, err := project.raises()
	if err != nil {
		return Result{Problems: []string{bounded(err.Error())}}
	}
	return compare(before, after, raises)
}

func compare(before, after []byte, raises []raise) Result {
	if len(before) > MaxBytes || len(after) > MaxBytes {
		return Result{Problems: []string{fmt.Sprintf("the lock file is larger than %d bytes", MaxBytes)}}
	}
	old, problems := read("old file", before)
	next, more := read("new file", after)
	if problems = append(problems, more...); len(problems) > 0 {
		return Result{Problems: problems[:min(len(problems), maxProblems)]}
	}
	comparison := comparison{old: old, next: next, wanted: raises}
	if comparison.sameBlocks() {
		comparison.findMoved()
		comparison.compareTheRest()
	}
	if len(comparison.moved) > MaxMoved {
		comparison.refuse("%d packages move, more than the %d that are compared", len(comparison.moved), MaxMoved)
	}
	if len(comparison.problems) > 0 {
		return Result{Problems: comparison.problems}
	}
	moved := comparison.packages()
	comparison.compareRaises(moved)
	if len(comparison.problems) > 0 {
		return Result{Problems: comparison.problems}
	}
	return Result{Moved: moved}
}

type comparison struct {
	old      document
	next     document
	moved    []int
	problems []string
	wanted   []raise
	raised   []raise
}

func (c *comparison) refuse(format string, values ...any) {
	if len(c.problems) < maxProblems {
		c.problems = append(c.problems, bounded(fmt.Sprintf(format, values...)))
	}
}

func (c *comparison) sameBlocks() bool {
	for index := range min(len(c.old.blocks), len(c.next.blocks)) {
		if was, is := c.old.blocks[index].name, c.next.blocks[index].name; was != is {
			c.refuse("new file, line %d: block %d is %s and was %s, so a package was added, removed or put elsewhere", c.next.blocks[index].start+1, index+1, is, was)
			return false
		}
	}
	if was, is := len(c.old.blocks), len(c.next.blocks); was != is {
		c.refuse("the new file has %d packages and the old one %d", is, was)
		return false
	}
	return true
}

// findMoved lists the blocks whose version or files differ. Only those are
// compared without them.
func (c *comparison) findMoved() {
	for index := range c.old.blocks {
		was, is := c.old.blocks[index], c.next.blocks[index]
		if !slices.Equal(c.old.changeable(was), c.next.changeable(is)) && c.old.fromIndex(was) && c.next.fromIndex(is) {
			c.moved = append(c.moved, index)
		}
	}
}

func (d document) fromIndex(b block) bool {
	return d.lines[b.source] == registrySource
}

// layoutProblem says why the changeable lines of a block cannot be told from
// the others.
func (b block) layoutProblem() string {
	switch {
	case b.version == absent:
		return "it has no version"
	case b.wheels == absent || b.closed == b.wheels+1:
		return "it names no wheel, so it would be built from its sdist"
	case b.sdist != absent && b.sdist != b.wheels-1:
		return "its sdist is not written directly above its wheels"
	default:
		return ""
	}
}

// changeable returns the lines of a block that may differ.
func (d document) changeable(b block) []string {
	var lines []string
	for index := b.start; index < b.end; index++ {
		if b.mayDiffer(index) {
			lines = append(lines, d.lines[index])
		}
	}
	return lines
}

func (b block) mayDiffer(index int) bool {
	return index == b.version || index == b.sdist || b.wheels != absent && index > b.wheels && index < b.closed
}

// withoutMoved returns the text with the changeable lines of the moved blocks
// taken out, and the number of each line that is left.
func (c *comparison) withoutMoved(d document) (lines []string, numbers []int) {
	moved := 0
	for index, line := range d.lines {
		for moved < len(c.moved) && index >= d.blocks[c.moved[moved]].end {
			moved++
		}
		if moved < len(c.moved) && d.blocks[c.moved[moved]].mayDiffer(index) {
			continue
		}
		lines, numbers = append(lines, line), append(numbers, index)
	}
	return lines, numbers
}

func (c *comparison) compareTheRest() {
	for _, index := range c.moved {
		for _, side := range []struct {
			which string
			block block
		}{{"old", c.old.blocks[index]}, {"new", c.next.blocks[index]}} {
			if problem := side.block.layoutProblem(); problem != "" {
				c.refuse("%s file, line %d (package %s): %s", side.which, side.block.start+1, side.block.name, problem)
			}
		}
	}
	if len(c.problems) > 0 {
		return
	}
	const rule = "only the version, the sdist and the wheels of a package from pypi.org may differ"
	was, _ := c.withoutMoved(c.old)
	is, numbers := c.withoutMoved(c.next)
	for index := range min(len(was), len(is)) {
		if was[index] != is[index] && !c.raisesHere(was[index], is[index], numbers[index]) {
			c.refuse("new file, line %d%s: %s, and this line was %q", numbers[index]+1, c.next.packageAt(numbers[index]), rule, was[index])
			return
		}
	}
	switch {
	case len(is) > len(was):
		c.refuse("new file, line %d%s: %s, and this line is new", numbers[len(was)]+1, c.next.packageAt(numbers[len(was)]), rule)
	case len(is) < len(was):
		c.refuse("new file: %s, and the line %q at its end is gone", rule, was[len(is)])
	}
}

func (d document) packageAt(line int) string {
	for _, b := range d.blocks {
		if line >= b.start && line < b.end {
			return " (package " + b.name + ")"
		}
	}
	return ""
}

func (c *comparison) packages() []Package {
	names := map[string]bool{}
	for _, index := range c.moved {
		names[c.next.blocks[index].name] = true
	}
	direct := map[string]bool{}
	for _, b := range c.next.blocks {
		if ownSource.MatchString(c.next.lines[b.source]) {
			for _, name := range b.edges {
				direct[name] = true
			}
		}
	}
	var found []Package
	for _, index := range c.moved {
		was, is := c.old.blocks[index], c.next.blocks[index]
		moved := Package{Name: is.name, OldVersion: c.old.versionOf(was), NewVersion: c.next.versionOf(is), Direct: direct[is.name]}
		moved.Files = c.next.filesOf(is)
		for _, name := range is.edges {
			if names[name] && name != is.name && !slices.Contains(moved.Requires, name) {
				moved.Requires = append(moved.Requires, name)
			}
		}
		slices.Sort(moved.Requires)
		problems := slices.Concat(versionProblems(moved), fileProblems(is.name, moved.OldVersion, c.old.filesOf(was), moved.NewVersion, moved.Files))
		for _, problem := range problems {
			c.refuse("new file, line %d (package %s): %s", is.start+1, is.name, problem)
		}
		found = append(found, moved)
	}
	return found
}

func (d document) versionOf(b block) string {
	return versionLine.FindStringSubmatch(d.lines[b.version])[1]
}

// filesOf reads the sdist and the wheels of a block. A line that is not
// written as uv writes a file of an index gives a file without a URL.
func (d document) filesOf(b block) []File {
	var files []File
	if b.sdist != absent {
		files = append(files, fileOf(sdistLine.FindStringSubmatch(d.lines[b.sdist]), false))
	}
	for index := b.wheels + 1; index < b.closed; index++ {
		files = append(files, fileOf(wheelLine.FindStringSubmatch(d.lines[index]), true))
	}
	return files
}

func fileOf(match []string, wheel bool) File {
	if match == nil {
		return File{Wheel: wheel}
	}
	size, _ := strconv.ParseInt(match[3], 10, 64)
	return File{URL: match[1], SHA256: match[2], Size: size, UploadTime: match[4], Wheel: wheel}
}

// PlainVersion reports whether a version consists of at most four numbers
// separated by dots, the only kind of version a package may move between.
func PlainVersion(text string) bool {
	return plainNumber.MatchString(text)
}

func versionProblems(moved Package) []string {
	if !PlainVersion(moved.OldVersion) || !PlainVersion(moved.NewVersion) {
		return []string{fmt.Sprintf("%s or %s is not a version of plain numbers", moved.OldVersion, moved.NewVersion)}
	}
	switch version.Classify(moved.OldVersion, moved.NewVersion) {
	case version.Patch, version.Minor, version.Major:
		return nil
	case version.Digest:
		return []string{"its files change and its version stays " + moved.NewVersion}
	case version.Unknown:
		fallthrough
	default:
		return []string{fmt.Sprintf("%s is not known to be higher than %s", moved.NewVersion, moved.OldVersion)}
	}
}

// fileProblems checks the files of both blocks, and that every wheel of the
// old block has one with the same tags in the new block.
func fileProblems(name, oldVersion string, old []File, newVersion string, next []File) []string {
	had, problems := tagsOf(name, oldVersion, old)
	has, more := tagsOf(name, newVersion, next)
	problems = append(problems, more...)
	for _, tags := range had {
		if !namesTags(has, tags) {
			problems = append(problems, fmt.Sprintf("the old version has a wheel for %s and the new block names none, so the sdist could be built there", strings.TrimSuffix(tags, wheelSuffix)))
		}
	}
	return problems
}

// tagsOf returns what follows the name and the version in the file name of
// each wheel, such as cp313-cp313-win_amd64.whl.
func tagsOf(name, release string, files []File) (tags, problems []string) {
	urls := map[string]bool{}
	for _, file := range files {
		named := file.URL[strings.LastIndexByte(file.URL, '/')+1:]
		switch found, isWheel := afterNameAndVersion(named, name, release); {
		case file.URL == "":
			problems = append(problems, "a file is not written as uv writes a file of pypi.org")
		case urls[file.URL]:
			problems = append(problems, file.URL+" is named twice")
		case !file.Wheel:
		case !isWheel || !strings.HasSuffix(found, wheelSuffix):
			problems = append(problems, fmt.Sprintf("the wheel %s is not named %s-%s- and its tags, with the name in any case and any of - _ . between its words", named, strings.ReplaceAll(name, nameSeparator, "_"), release))
		case namesTags(tags, found):
			problems = append(problems, "two wheels are for "+strings.TrimSuffix(found, wheelSuffix))
		default:
			tags = append(tags, found)
		}
		urls[file.URL] = true
	}
	return tags, problems
}

// namesTags reports whether one of the wheels is for the same tags.
func namesTags(wheels []string, tags string) bool {
	return slices.ContainsFunc(wheels, func(other string) bool { return inOneOrder(other) == inOneOrder(tags) })
}

// inOneOrder sorts the alternatives between the dots of the last three parts,
// which are the tags for the interpreter, its interface and the platform. A
// wheel fits if any combination of them does, so their order says nothing, and
// publishers' tools write it differently. A build number in front stays as it is.
func inOneOrder(tags string) string {
	parts := strings.Split(strings.TrimSuffix(tags, wheelSuffix), versionSeparator)
	for index := max(0, len(parts)-compatibilityTags); index < len(parts); index++ {
		alternatives := strings.Split(parts[index], ".")
		slices.Sort(alternatives)
		parts[index] = strings.Join(alternatives, ".")
	}
	return strings.Join(parts, versionSeparator)
}

// afterNameAndVersion returns what follows the name of a package, a hyphen,
// a version and another hyphen at the start of a file name. The name may be
// written in any case, and with any run of hyphens, underscores and dots where
// the lock file writes a hyphen, which are the spellings pypi.org takes for
// one project. The version has to be written as the lock file writes it.
func afterNameAndVersion(named, name, release string) (rest string, found bool) {
	rest = named
	for index := range len(name) {
		if name[index] == nameSeparator[0] {
			separated := strings.TrimLeft(rest, fileSeparators)
			if separated == rest {
				return "", false
			}
			rest = separated
			continue
		}
		if rest == "" || lowerASCII(rest[0]) != name[index] {
			return "", false
		}
		rest = rest[1:]
	}
	return strings.CutPrefix(rest, versionSeparator+release+versionSeparator)
}

func lowerASCII(letter byte) byte {
	if letter >= 'A' && letter <= 'Z' {
		return letter + 'a' - 'A'
	}
	return letter
}
