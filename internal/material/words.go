package material

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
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

var nextToVersion = regexp.MustCompile(`(?:version|tag|digest)["']?\s*[:=]`)

// word is the last part of a name in lower case, as is all text it is looked
// for in. The pattern in finds it where it names an
// image, and version finds what makes a line about a version of it.
type word struct {
	name    string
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
	return word{name: name, in: regexp.MustCompile(strings.Join(places, "|")), version: regexp.MustCompile(strings.Join(about, "|"))}
}

// needles is what is looked for. It counts the characters and lines that are
// looked at, so that a test notices if one is looked at again and again.
type needles struct {
	texts  map[relevance][]string
	words  []word
	looked *int
}

func (n needles) lookAt(text string) string {
	*n.looked += len(text)
	return text
}

func needlesFor(updates []facts.Update) needles {
	wanted := needles{texts: map[relevance][]string{}, looked: new(int)}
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
			for _, spelling := range spellingsOf(update.Datasource, name) {
				wanted.words = append(wanted.words, newWord(spelling, update.OldVersion, update.NewVersion))
			}
		}
		if old := numbersOf(update.OldVersion); !onlyDigest(update) && len(strings.Split(old, ".")) >= versionComponents {
			add(namesOldContent, old)
		}
	}
	return wanted
}

// withPublishers also looks for other images of the same publisher, which is
// worth it only next to a changed file. The name of a package of pypi.org says
// nothing about its publisher.
func withPublishers(wanted needles, updates []facts.Update) needles {
	extended := needles{texts: maps.Clone(wanted.texts), words: wanted.words, looked: wanted.looked}
	for _, update := range updates {
		if update.Datasource == facts.PyPI {
			continue
		}
		publisher := path.Base(path.Dir(update.Datasource.Canonical(update.Package)))
		if publisher != officialImages {
			extended.texts[namedByPart] = append(extended.texts[namedByPart], strings.ToLower(publisher)+"/")
		}
	}
	return extended
}

// anywhereIn is quick: most files of a repository name no update at all.
func (n needles) anywhereIn(lowered string) bool {
	for level := range n.texts {
		if n.has(level, lowered) {
			return true
		}
	}
	return slices.ContainsFunc(n.words, func(word word) bool { return strings.Contains(lowered, word.name) })
}

func (n needles) has(level relevance, lowered string) bool {
	lowered = n.lookAt(lowered)
	return slices.ContainsFunc(n.texts[level], func(text string) bool { return strings.Contains(lowered, text) })
}

// namesIn reports whether a text has an update's full name, its old version or
// digest, or a word in a place for an image.
func (n needles) namesIn(lowered string) bool {
	return n.has(namedInFull, lowered) || n.has(namesOldContent, lowered) || slices.ContainsFunc(n.words, func(word word) bool { return word.in.MatchString(lowered) })
}

type namedLines []relevance

func (n namedLines) relevance() relevance {
	highest := unrelated
	for _, level := range n {
		highest = max(highest, level)
	}
	return highest
}

// alone returns the lines that name an update by more than a level, without any
// line around them.
func (n namedLines) alone(name string, lines []string, level relevance) []review.Mention {
	var found []review.Mention
	for index, line := range lines {
		if n[index] > level {
			found = append(found, review.Mention{Path: review.Visible(name), Line: index + 1, Text: review.Visible(line)})
		}
	}
	return found
}

// namedIn does not look closer at a line that has something and is too long to
// be shown.
func (n needles) namedIn(lowered []string) namedLines {
	named := make(namedLines, len(lowered))
	for index, line := range lowered {
		switch {
		case !n.anywhereIn(line):
		case len(line) > maxShownLine:
			named[index] = tooLongToShow
		default:
			named[index] = n.levelOf(line)
		}
		if named[index] == onlyNamedByWord && slices.ContainsFunc(lowered[max(0, index-1):min(len(lowered), index+2)], func(line string) bool { return hasVersionKey(n.lookAt(line)) }) {
			named[index] = namedByPart
		}
	}
	return named
}

func hasVersionKey(lowered string) bool {
	return strings.ContainsAny(lowered, ":=") && nextToVersion.MatchString(lowered)
}

// levelOf says how a line names the updates, and whether it has only a word.
func (n needles) levelOf(lowered string) relevance {
	for level := namesOldContent; level > onlyNamedByWord; level-- {
		if n.has(level, lowered) {
			return level
		}
	}
	level := unrelated
	for _, word := range n.words {
		found := placesOf(word.name, lowered)
		if len(found) == 0 {
			continue
		}
		if word.in.MatchString(n.lookAt(lowered)) || n.near(found, word.version.FindAllStringIndex(n.lookAt(lowered), -1)) {
			return namedByPart
		}
		level = onlyNamedByWord
	}
	return level
}

func placesOf(name, lowered string) [][]int {
	var found [][]int
	for from := 0; ; {
		at := strings.Index(lowered[from:], name)
		if at < 0 {
			return found
		}
		found = append(found, []int{from + at, from + at + len(name)})
		from += at + len(name)
	}
}

// near reports whether any two places of the lists, which are in order, are
// close together.
func (n needles) near(words, versions [][]int) bool {
	next := 0
	for _, word := range words {
		*n.looked++
		for next < len(versions) && versions[next][1]+besideVersion < word[0] {
			next++
			*n.looked++
		}
		if next < len(versions) && versions[next][0] <= word[1]+besideVersion {
			return true
		}
	}
	return false
}
