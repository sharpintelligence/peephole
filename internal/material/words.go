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
	besideVersion     = 200
	maxShownLine      = 48 << 10
)

// relevance orders lines: what still names the old version or digest is most
// likely a pin that was left behind, and a line that has nothing but the last
// part of a name can be about anything.
type relevance int

const (
	tooLongToShow relevance = iota - 1
	unrelated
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

// namesIn reports whether a text has an update's full name, its old version or
// digest, or a word in a place for an image.
func (n needles) namesIn(text string) bool {
	for _, level := range []relevance{namedInFull, namesOldContent} {
		if pattern := n.exact[level]; pattern != nil && pattern.MatchString(text) {
			return true
		}
	}
	return slices.ContainsFunc(n.words, func(word word) bool { return word.in.MatchString(text) })
}

type namedLines []relevance

func (n namedLines) relevance() relevance {
	highest := unrelated
	for _, level := range n {
		highest = max(highest, level)
	}
	return highest
}

// namedIn does not look closer at a line that has something and is too long to
// be shown.
func (n needles) namedIn(lines []string) namedLines {
	named := make(namedLines, len(lines))
	for index, line := range lines {
		switch {
		case !n.anywhereIn(line):
		case len(line) > maxShownLine:
			named[index] = tooLongToShow
		default:
			named[index] = n.levelOf(line)
		}
		if named[index] == onlyNamedByWord && slices.ContainsFunc(lines[max(0, index-1):min(len(lines), index+2)], nextToVersion.MatchString) {
			named[index] = namedByPart
		}
	}
	return named
}

// levelOf says how a line names the updates, and whether it has only a word.
func (n needles) levelOf(line string) relevance {
	for level := namesOldContent; level > onlyNamedByWord; level-- {
		if pattern := n.exact[level]; pattern != nil && pattern.MatchString(line) {
			return level
		}
	}
	level := unrelated
	for _, word := range n.words {
		found := word.found.FindAllStringIndex(line, -1)
		if len(found) == 0 {
			continue
		}
		if word.in.MatchString(line) || near(found, word.version.FindAllStringIndex(line, -1)) {
			return namedByPart
		}
		level = onlyNamedByWord
	}
	return level
}

// near reports whether any two places of the lists, which are in order, are
// close together.
func near(words, versions [][]int) bool {
	next := 0
	for _, word := range words {
		for next < len(versions) && versions[next][1]+besideVersion < word[0] {
			next++
		}
		if next < len(versions) && versions[next][0] <= word[1]+besideVersion {
			return true
		}
	}
	return false
}
