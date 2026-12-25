package uvlock

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	text    = `"[ !#-\[\]-~]*"`
	number  = `(?:0|[1-9][0-9]{0,17})`
	key     = `[A-Za-z0-9_-]+`
	texts   = `\[(?:` + text + `(?:, ` + text + `)*)?\]`
	plain   = `(?:` + text + `|` + number + `|` + texts + `)`
	inner   = `\{ ` + key + ` = ` + plain + `(?:, ` + key + ` = ` + plain + `)* \}`
	value   = `(?:` + plain + `|` + inner + `)`
	table   = `\{ ` + key + ` = ` + value + `(?:, ` + key + ` = ` + value + `)* \}`
	tables  = `\[` + table + `(?:, ` + table + `)*\]`
	name    = `[a-z0-9]+(?:-[a-z0-9]+)*`
	stamp   = `[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{0,2}[1-9])?Z`
	address = `https://[A-Za-z0-9.-]+(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)+`
	file    = `\{ url = "(` + address + `)", hash = "sha256:([0-9a-f]{64})", size = (` + number + `), upload-time = "(` + stamp + `)" \}`
	indent  = "    "
	closing = "]"

	blockHeader = "[[package]]"
	versionKey  = "version"
	sourceKey   = "source"
	sdistKey    = "sdist"
	wheelsKey   = "wheels"
	maxProblems = 10
	maxProblem  = 400
	cut         = "…"
)

var (
	setting     = regexp.MustCompile(`^(` + key + `) = (?:` + plain + `|` + table + `|` + tables + `)$`)
	opening     = regexp.MustCompile(`^(` + key + `) = \[$`)
	entry       = regexp.MustCompile(`^` + indent + `(?:` + text + `|` + table + `),$`)
	nameLine    = regexp.MustCompile(`^name = "(` + name + `)"$`)
	versionLine = regexp.MustCompile(`^version = "([ !#-\[\]-~]*)"$`)
	sourceLine  = regexp.MustCompile(`^source = ` + table + `$`)
	sdistLine   = regexp.MustCompile(`^sdist = ` + file + `$`)
	wheelLine   = regexp.MustCompile(`^` + indent + file + `,$`)
	edge        = regexp.MustCompile(`\{ name = "(` + name + `)"`)
	aboveBlocks = regexp.MustCompile(`^\[(?:options|manifest)(?:\.[a-z0-9-]+)*\]$`)
	ownSource   = regexp.MustCompile(`^source = \{ (?:virtual|editable) = `)
	plainNumber = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,17})(?:\.(?:0|[1-9][0-9]{0,17})){0,3}$`)
)

// insideBlock are the tables uv writes below a package, and whether their
// lists name what the package depends on.
var insideBlock = map[string]bool{
	"[package.optional-dependencies]": true,
	"[package.dev-dependencies]":      true,
	"[package.metadata]":              false,
	"[package.metadata.requires-dev]": false,
}

const absent = -1

// block is one [[package]] of a lock file, by the numbers of its lines.
// wheels and closed are the lines that open and close the list of wheels.
type block struct {
	start   int
	end     int
	name    string
	version int
	source  int
	sdist   int
	wheels  int
	closed  int
	edges   []string
}

type document struct {
	lines  []string
	blocks []block
}

type place int

const (
	above place = iota
	wantsName
	wantsVersion
	wantsSource
	body
	below
)

type list int

const (
	noList list = iota
	plainList
	wheelList
)

type reader struct {
	document
	which    string
	place    place
	list     list
	edges    bool
	seen     map[string]bool
	names    map[string]bool
	problems []string
}

// read splits a lock file into its blocks. Every line has to be one that uv
// writes; this is no TOML reader.
func read(which string, content []byte) (document, []string) {
	state := reader{which: which, seen: map[string]bool{}, names: map[string]bool{}}
	state.lines = strings.Split(string(content), "\n")
	for index, line := range state.lines {
		if len(state.problems) >= maxProblems {
			break
		}
		state.take(index, line)
	}
	if state.list != noList || state.place == wantsName || state.place == wantsVersion || state.place == wantsSource {
		state.refuse(len(state.lines)-1, "the file ends inside a list or at the head of a package")
	}
	state.finish(len(state.lines))
	return state.document, state.problems
}

func (r *reader) refuse(index int, format string, values ...any) {
	where := fmt.Sprintf("%s, line %d", r.which, index+1)
	if r.place != above && len(r.blocks) > 0 && r.current().name != "" {
		where += " (package " + r.current().name + ")"
	}
	r.problems = append(r.problems, bounded(where+": "+fmt.Sprintf(format, values...)))
}

// bounded cuts a problem that repeats a long line of a lock file.
func bounded(problem string) string {
	if len(problem) <= maxProblem {
		return problem
	}
	return strings.ToValidUTF8(problem[:maxProblem], "") + cut
}

func (r *reader) current() *block {
	return &r.blocks[len(r.blocks)-1]
}

func (r *reader) finish(end int) {
	if len(r.blocks) > 0 {
		r.current().end = end
	}
}

func (r *reader) take(index int, line string) {
	switch {
	case r.list != noList:
		r.takeListLine(index, line)
	case r.place == wantsName:
		r.takeName(index, line)
	case r.place == wantsVersion && versionLine.MatchString(line):
		r.current().version, r.place = index, wantsSource
	case r.place == wantsVersion || r.place == wantsSource:
		if !sourceLine.MatchString(line) {
			r.refuse(index, "a package starts with its name, its version and its source, each written as uv writes it")
		}
		r.current().source, r.place = index, body
	case line == blockHeader:
		r.finish(index)
		r.blocks = append(r.blocks, block{start: index, version: absent, source: absent, sdist: absent, wheels: absent, closed: absent})
		r.place, r.seen = wantsName, map[string]bool{"name": true, versionKey: true, sourceKey: true}
	case line == "":
	case strings.HasPrefix(line, "["):
		r.takeHeader(index, line)
	default:
		r.takeSetting(index, line)
	}
}

func (r *reader) takeName(index int, line string) {
	r.place = wantsVersion
	match := nameLine.FindStringSubmatch(line)
	if match == nil {
		r.refuse(index, "the name of a package is not written in lower case with single hyphens")
		return
	}
	if r.names[match[1]] {
		r.refuse(index, "%s has two blocks", match[1])
	}
	r.names[match[1]], r.current().name = true, match[1]
}

func (r *reader) takeHeader(index int, line string) {
	names, inside := insideBlock[line]
	switch {
	case r.place == above && aboveBlocks.MatchString(line):
	case r.place != above && inside:
		r.place, r.edges = below, names
	default:
		r.refuse(index, "uv does not write the table %s here", line)
	}
	r.seen = map[string]bool{}
}

func (r *reader) takeSetting(index int, line string) {
	match := opening.FindStringSubmatch(line)
	if match != nil {
		r.list = plainList
	} else if match = setting.FindStringSubmatch(line); match == nil {
		r.refuse(index, "uv does not write a line like this")
		return
	}
	if r.seen[match[1]] {
		r.refuse(index, "%s is set twice", match[1])
	}
	r.seen[match[1]] = true
	if r.place == above {
		return
	}
	current := r.current()
	if r.place == body || r.edges {
		current.addEdges(line)
	}
	if r.place != body {
		return
	}
	switch match[1] {
	case sdistKey:
		current.sdist = index
	case wheelsKey:
		current.wheels = index
		if r.list == noList {
			r.refuse(index, "the wheels are not a list over several lines")
			return
		}
		r.list = wheelList
	}
}

func (r *reader) takeListLine(index int, line string) {
	switch {
	case line == closing:
		if r.list == wheelList {
			r.current().closed = index
		}
		r.list = noList
	case !entry.MatchString(line):
		r.refuse(index, "uv does not write a list entry like this")
	case r.list == plainList && (r.place == body || r.place == below && r.edges):
		r.current().addEdges(line)
	}
}

func (b *block) addEdges(line string) {
	for _, match := range edge.FindAllStringSubmatch(line, -1) {
		b.edges = append(b.edges, match[1])
	}
}
