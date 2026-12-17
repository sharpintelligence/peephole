package material

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	shortestName      = 4
	versionComponents = 3
	leastAround       = 50
	besideVersion     = 200
	cutMark           = "…"
)

// relevance orders lines: what still names the old version or digest is most
// likely a pin that was left behind, and a line that has nothing but the last
// part of a name can be about anything.
type relevance int

const (
	unrelated relevance = iota
	onlyNamedByWord
	namedByPart
	namedInFull
	namesOldContent
	besideAPin
)

// aboutVersions finds what a version is called, and versions with a dot.
// nextToVersion finds the keys that have one.
const aboutVersions = `\d\.\d|version|digest|sha256|image|(?:^|[^a-z])tags?(?:$|[^a-z])`

var nextToVersion = regexp.MustCompile(`(?i)(?:version|tag|digest)["']?\s*[:=]`)

// word is the last part of a name. The pattern in finds it where it names an
// image, and version finds what makes a line about a version of it.
type word struct {
	name    string
	found   *regexp.Regexp
	in      *regexp.Regexp
	version *regexp.Regexp
}

// newWord finds a name before a tag or a digest, at the end of a path, as the
// value of a key for images and as the base of a build.
func newWord(name string, versions ...string) word {
	quoted := regexp.QuoteMeta(name)
	places := []string{
		`(?:^|[^\w.-])` + quoted + `(?::[^\s/:]|@)`,
		`/` + quoted + `(?:$|[^\w./-])`,
		`(?:image|repository|chart|package|packagename|depname|newname)["']?\s*[:=]\s*["']?[^\s"']*` + quoted,
		`^\s*from\s(?:.*\s)?\S*` + quoted,
	}
	about := []string{aboutVersions}
	for _, version := range versions {
		if major, _, _ := strings.Cut(numbersOf(version), "."); major != "" {
			about = append(about, `(?:^|[^\d.:-])`+major+`(?:$|[^\d:-])`)
		}
	}
	return word{
		name: name, found: ignoringCase(quoted), in: ignoringCase(strings.Join(places, "|")), version: ignoringCase(strings.Join(about, "|")),
	}
}

func ignoringCase(pattern string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + pattern) }

type needles struct {
	texts map[relevance][]string
	exact map[relevance]*regexp.Regexp
	words []word
}

func needlesFor(updates []facts.Update) needles {
	wanted := needles{texts: map[relevance][]string{}}
	add := func(level relevance, text string) {
		wanted.texts[level] = append(wanted.texts[level], strings.ToLower(text))
	}
	for _, update := range updates {
		name := path.Base(update.Package)
		if name != update.Package {
			add(namedInFull, update.Package)
		}
		if registry, rest, found := strings.Cut(update.Package, "/"); found && strings.Contains(registry, ".") && strings.Contains(rest, "/") {
			add(namedInFull, rest)
		}
		if update.OldDigest != "" && update.OldDigest != update.NewDigest {
			add(namesOldContent, hexOf(update.OldDigest))
		}
		if len(name) >= shortestName || name == update.Package {
			wanted.words = append(wanted.words, newWord(strings.ToLower(name), update.OldVersion, update.NewVersion))
		}
		if old := numbersOf(update.OldVersion); !onlyDigest(update) && len(strings.Split(old, ".")) >= versionComponents {
			add(namesOldContent, old)
		}
	}
	return wanted.compiled()
}

func (n needles) compiled() needles {
	n.exact = map[relevance]*regexp.Regexp{}
	for level, texts := range n.texts {
		quoted := make([]string, len(texts))
		for index, text := range texts {
			quoted[index] = regexp.QuoteMeta(text)
		}
		n.exact[level] = ignoringCase(strings.Join(quoted, "|"))
	}
	return n
}

// withPublishers also looks for other images of the same publisher, which is
// worth it only next to a changed file.
func withPublishers(wanted needles, updates []facts.Update) needles {
	extended := needles{texts: maps.Clone(wanted.texts), words: wanted.words}
	for _, update := range updates {
		publisher := path.Base(path.Dir(update.Datasource.Canonical(update.Package)))
		if publisher != officialImages {
			extended.texts[namedByPart] = append(extended.texts[namedByPart], strings.ToLower(publisher)+"/")
		}
	}
	return extended.compiled()
}

// anywhereIn is quick: most files of a repository name no update at all.
func (n needles) anywhereIn(text string) bool {
	text = strings.ToLower(text)
	isIn := func(name string) bool { return strings.Contains(text, name) }
	for _, texts := range n.texts {
		if slices.ContainsFunc(texts, isIn) {
			return true
		}
	}
	return slices.ContainsFunc(n.words, func(word word) bool { return isIn(word.name) })
}

// namedLine says how a line names the updates, and by which words if by
// nothing else.
type namedLine struct {
	level relevance
	words []string
}

type namedLines []namedLine

func (n namedLines) relevance() relevance {
	highest := unrelated
	for _, line := range n {
		highest = max(highest, line.level)
	}
	return highest
}

func (n needles) namedIn(lines []string) namedLines {
	named := make(namedLines, len(lines))
	for index, line := range lines {
		if !n.anywhereIn(line) {
			continue
		}
		spans, words := n.spansIn(line)
		for _, span := range spans {
			named[index].level = max(named[index].level, span.level)
		}
		if named[index].level > onlyNamedByWord {
			continue
		}
		named[index].words = words
		before, after := max(0, index-1), min(len(lines), index+2)
		if len(words) > 0 && slices.ContainsFunc(lines[before:after], nextToVersion.MatchString) {
			named[index] = namedLine{level: namedByPart}
		}
	}
	return named
}

type span struct {
	level      relevance
	start, end int
}

// spansIn returns what names an update in a line, and the words in it that
// stand neither in a place for an image nor beside a version.
func (n needles) spansIn(line string) (spans []span, onlyWords []string) {
	add := func(level relevance, places [][]int) {
		for _, place := range places {
			spans = append(spans, span{level, place[0], place[1]})
		}
	}
	for level, pattern := range n.exact {
		add(level, pattern.FindAllStringIndex(line, -1))
	}
	for _, word := range n.words {
		inPlace := word.in.FindAllStringIndex(line, -1)
		for _, place := range word.found.FindAllStringIndex(line, -1) {
			from := max(0, place[0]-besideVersion)
			for _, version := range word.version.FindAllStringIndex(line[from:min(len(line), place[1]+besideVersion)], -1) {
				inPlace = append(inPlace, []int{min(place[0], from+version[0]), max(place[1], from+version[1])})
			}
		}
		add(namedByPart, inPlace)
		if first := word.found.FindStringIndex(line); first != nil && len(inPlace) == 0 {
			add(onlyNamedByWord, [][]int{first})
			onlyWords = append(onlyWords, word.name)
		}
	}
	return spans, onlyWords
}

// clip cuts a long line around everything that names an update in it, and
// reports whether all of that is shown.
func (n needles) clip(line string) (clipped string, showsNames bool) {
	if len(line) <= maxMentionLine {
		return line, true
	}
	beginning := strings.ToValidUTF8(line[:maxMentionLine], "") + cutMark
	spans, _ := n.spansIn(line)
	if len(spans) == 0 {
		return beginning, true
	}
	var text strings.Builder
	parts := joined(spans, 0)
	room := maxMentionLine
	for _, part := range parts {
		room -= part.end - part.start
	}
	const sides = 2
	around := room / (sides * len(parts))
	if around < leastAround {
		return beginning, false
	}
	shown := 0
	for _, part := range joined(parts, around) {
		start, end := max(0, part.start-around), min(len(line), part.end+around)
		if start > shown {
			_, _ = text.WriteString(cutMark)
		}
		_, _ = text.WriteString(strings.ToValidUTF8(line[start:end], ""))
		shown = end
	}
	if shown < len(line) {
		_, _ = text.WriteString(cutMark)
	}
	return text.String(), true
}

// joined merges parts whose surroundings touch.
func joined(spans []span, around int) []span {
	slices.SortFunc(spans, func(first, second span) int { return first.start - second.start })
	var parts []span
	for _, next := range spans {
		if last := len(parts) - 1; last >= 0 && next.start-around <= parts[last].end+around {
			parts[last].end = max(parts[last].end, next.end)
			continue
		}
		parts = append(parts, next)
	}
	return parts
}
