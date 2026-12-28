package miselock

import (
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	absent         = -1
	platformsStart = `."platforms.`
	platformsEnd   = `"]`
	longText       = `"""`
	longLiteral    = `'''`
	gainedSource   = `checksum_source = "mise-versions"`
	provenance     = `provenance = "github-attestations"`
)

var (
	header       = regexp.MustCompile(`^\[\[?([A-Za-z0-9_-]+)(?:\.([A-Za-z0-9_-]+|"[ !#-\[\]-~]*"))*\]\]?$`)
	headerOfTool = regexp.MustCompile(`^\[\[?tools\.(?:([A-Za-z0-9_-]+)|"([ !#-\[\]-~]*)")[.\]]`)
	backendLine  = regexp.MustCompile(`^backend = ` + plainText + `$`)
	platformName = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+){1,3}$`)
	checksumLine = regexp.MustCompile(`^checksum = "(sha256:[0-9a-f]{64})"$`)
	addressLine  = regexp.MustCompile(`^url = "(https://github\.com(?:/[A-Za-z0-9._+~%@-]+)+)"$`)
	apiLine      = regexp.MustCompile(`^url_api = "(https://api\.github\.com(?:/[A-Za-z0-9._-]+)+)"$`)
	longTexts    = []string{longText, longLiteral}
)

// platform is what an entry says about one platform, by the numbers of its lines.
type platform struct {
	name     string
	checksum int
	source   int
	address  int
	api      int
}

// entry is what a lock file says about one tool, by the numbers of its lines.
type entry struct {
	start      int
	version    int
	specifiers int
	platforms  []platform
}

func (e entry) names() []string {
	var names []string
	for _, platform := range e.platforms {
		names = append(names, platform.name)
	}
	return names
}

func (e entry) sources() int {
	count := 0
	for _, platform := range e.platforms {
		if platform.source != absent {
			count++
		}
	}
	return count
}

// compareLocks puts what the new lock file says about the tools that moved
// into the old one, which must then be the new one. It fills in the artifacts.
func (c *comparison) compareLocks(before, after []string, moved []Tool) {
	replaced, added := map[int]string{}, map[int]string{}
	for index := range moved {
		tool := &moved[index]
		was, found := c.entryOf(oldFile, before, tool.Name, tool.OldVersion)
		is, foundToo := c.entryOf(newFile, after, tool.Name, tool.NewVersion)
		if !found || !foundToo {
			continue
		}
		if !slices.Equal(was.names(), is.names()) {
			c.refuse(facts.MiseLock, "%s has other platforms than before, or has them in another order", tool.Name)
			continue
		}
		replaced[was.version], replaced[was.specifiers] = after[is.version], after[is.specifiers]
		gained := was.sources() == 0 && is.sources() == len(is.platforms)
		for number, old := range was.platforms {
			next := is.platforms[number]
			address, api := addressLine.FindStringSubmatch(after[next.address])[1], ""
			if strings.ReplaceAll(addressLine.FindStringSubmatch(before[old.address])[1], tool.OldVersion, tool.NewVersion) != address {
				c.refuse(facts.MiseLock, "line %d: the address of %s for %s is not the old one with the new version in it", next.address+1, tool.Name, next.name)
			}
			replaced[old.checksum], replaced[old.address] = after[next.checksum], after[next.address]
			if old.api != absent && next.api != absent {
				replaced[old.api], api = after[next.api], apiLine.FindStringSubmatch(after[next.api])[1]
			}
			if gained {
				added[old.checksum] = gainedSource
			}
			tool.Artifacts = append(tool.Artifacts, facts.LockedArtifact{Platform: next.name, URL: address, APIURL: api, Checksum: checksumLine.FindStringSubmatch(after[next.checksum])[1]})
		}
	}
	if len(c.problems) == 0 {
		c.sameLines(rewritten(before, replaced, added), after)
	}
}

func rewritten(lines []string, replaced, added map[int]string) []string {
	var result []string
	for index, line := range lines {
		if text, found := replaced[index]; found {
			line = text
		}
		result = append(result, line)
		if text, found := added[index]; found {
			result = append(result, text)
		}
	}
	return result
}

func (c *comparison) sameLines(want, got []string) {
	const rule = "only the version, the addresses and the checksums of a tool that mise.toml moves may differ"
	for index := range min(len(want), len(got)) {
		if want[index] != got[index] {
			c.refuse(facts.MiseLock, "line %d: %s", index+1, rule)
			return
		}
	}
	if len(want) != len(got) {
		c.refuse(facts.MiseLock, "%s, and lines were added or removed at its end", rule)
	}
}

// entryOf finds the one entry of a tool. Every header of the file has to be
// written as mise writes it, so that no other spelling hides a second one.
func (c *comparison) entryOf(which string, lines []string, name, version string) (entry, bool) {
	var headers []int
	for index, line := range lines {
		if slices.ContainsFunc(longTexts, func(mark string) bool { return strings.Contains(line, mark) }) {
			c.refuse(facts.MiseLock, "%sfile, line %d: mise does not write a text over several lines", which, index+1)
			return entry{}, false
		}
		if !strings.HasPrefix(strings.TrimLeft(line, " \t"), "[") {
			continue
		}
		if !header.MatchString(line) {
			c.refuse(facts.MiseLock, "%sfile, line %d: mise does not write a header like this", which, index+1)
			return entry{}, false
		}
		if match := headerOfTool.FindStringSubmatch(line); match != nil && (match[1] == name || match[2] == name) {
			headers = append(headers, index)
		}
	}
	if len(headers) == 0 {
		c.refuse(facts.MiseLock, "the %sfile has no entry of %s", which, name)
		return entry{}, false
	}
	reader := entryReader{lines: lines, next: headers[0]}
	found, valid := reader.read(name, version)
	if !valid {
		c.refuse(facts.MiseLock, "%sfile, line %d: the entry of %s is not one that is compared: its version as in mise.toml, its backend, that version as its only specifier, and for each platform a SHA-256, an address on github.com and at most the origin of the checksum, an address at GitHub's API and the attestations of GitHub", which, reader.next+1, name)
		return entry{}, false
	}
	if last := headers[len(headers)-1]; last >= reader.next || len(headers) != len(found.platforms)+1 {
		c.refuse(facts.MiseLock, "%sfile, line %d: %s has more than one entry", which, last+1, name)
		return entry{}, false
	}
	return found, true
}

// entryReader reads the lines of one entry in the order in which mise writes
// them. Where it stops, next is the line that it does not know.
type entryReader struct {
	lines []string
	next  int
}

func (r *entryReader) is(text string) bool {
	return r.next < len(r.lines) && r.lines[r.next] == text
}

func (r *entryReader) take(matches bool) int {
	if !matches {
		return absent
	}
	r.next++
	return r.next - 1
}

func (r *entryReader) takeText(text string) int {
	return r.take(r.is(text))
}

func (r *entryReader) takeLine(form *regexp.Regexp) int {
	return r.take(r.next < len(r.lines) && form.MatchString(r.lines[r.next]))
}

func (r *entryReader) read(name, version string) (entry, bool) {
	var found entry
	if found.start = r.takeText("[[tools." + name + "]]"); found.start == absent {
		return found, false
	}
	if found.version = r.takeText(`version = "` + version + `"`); found.version == absent {
		return found, false
	}
	if r.takeLine(backendLine) == absent {
		return found, false
	}
	if found.specifiers = r.takeText(`specifiers = ["` + version + `"]`); found.specifiers == absent {
		return found, false
	}
	for r.takeText("") != absent {
		platform, there, valid := r.readPlatform("[tools." + name + platformsStart)
		if !there {
			return found, len(found.platforms) > 0 && (r.next == len(r.lines) || strings.HasPrefix(r.lines[r.next], "["))
		}
		if !valid || slices.Contains(found.names(), platform.name) {
			return found, false
		}
		found.platforms = append(found.platforms, platform)
	}
	return found, len(found.platforms) > 0 && r.next == len(r.lines)
}

func (r *entryReader) readPlatform(start string) (found platform, there, valid bool) {
	if r.next == len(r.lines) {
		return found, false, true
	}
	rest, there := strings.CutPrefix(r.lines[r.next], start)
	if !there {
		return found, false, true
	}
	name, closed := strings.CutSuffix(rest, platformsEnd)
	if !closed || !platformName.MatchString(name) {
		return found, true, false
	}
	r.next++
	found.name = name
	if found.checksum = r.takeLine(checksumLine); found.checksum == absent {
		return found, true, false
	}
	found.source = r.takeText(gainedSource)
	if found.address = r.takeLine(addressLine); found.address == absent {
		return found, true, false
	}
	found.api = r.takeLine(apiLine)
	r.takeText(provenance)
	return found, true, true
}
