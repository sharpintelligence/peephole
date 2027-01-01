package review

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	lineOrRange = regexp.MustCompile(`^([1-9][0-9]{0,8})(?:-([1-9][0-9]{0,8}))?$`)
	placeInList = regexp.MustCompile(`^(.+?):([1-9][0-9-]*(?:\s*,\s*[1-9][0-9-]*)*)$`)
	// addressInText ends where the punctuation of Markdown or HTML does.
	addressInText = regexp.MustCompile("https://[^\\s<>\"'`()\\[\\]]*[^\\s<>\"'`()\\[\\].,;:!?*]")
	placeToPlace  = regexp.MustCompile(`^(.+):([1-9][0-9]*)-(.+):([1-9][0-9]*)$`)
)

// find returns what a source points to among what the prompt shows, each in the
// form of a source. Agents write the same place in several ways: several lines
// of one file in a list, a range that begins or ends at a line that is not
// shown, or only the name of the file. With exact set
// only a source as it was shown is found. Nothing is found if any of it points
// to something that is not shown.
func (b Brief) find(source string, exact bool) []string {
	source = RestoreSource(strings.TrimSpace(source))
	if b.shows(source) {
		return []string{source}
	}
	if exact {
		return nil
	}
	if found := b.noteWith(source); found != "" {
		return []string{found}
	}
	if lines := b.linesOf(source); len(lines) > 0 {
		return places(source, lines)
	}
	if match := placeToPlace.FindStringSubmatch(source); match != nil && match[1] == match[3] {
		source = match[1] + ":" + match[2] + "-" + match[4]
	}
	if match := placeInList.FindStringSubmatch(source); match != nil {
		return b.findLines(match[1], strings.Split(match[2], ","))
	}
	return nil
}

// noteWith returns the address of the release note in which an address stands.
// Whoever cites a link of a note has read the note and not what is behind it.
func (b Brief) noteWith(address string) string {
	if !strings.Contains(address, "://") || !ValidSource(address) {
		return ""
	}
	for _, note := range b.notes {
		if b.shown[note.URL] && slices.Contains(addressInText.FindAllString(note.Text, -1), address) {
			return note.URL
		}
	}
	return ""
}

// findLines returns nothing unless each of the entries has a line that is shown.
func (b Brief) findLines(file string, entries []string) []string {
	lines := b.linesOf(file)
	var found []string
	for _, entry := range entries {
		match := lineOrRange.FindStringSubmatch(strings.TrimSpace(entry))
		if match == nil {
			return nil
		}
		first, _ := strconv.Atoi(match[1])
		last := first
		if match[2] != "" {
			last, _ = strconv.Atoi(match[2])
		}
		inside := slices.DeleteFunc(slices.Clone(lines), func(line int) bool { return line < first || line > last })
		if len(inside) == 0 {
			return nil
		}
		found = append(found, places(file, inside)...)
	}
	return found
}

// linesOf returns the lines of a file that the prompt shows, in order.
func (b Brief) linesOf(file string) []int {
	if strings.Contains(file, "://") {
		return nil
	}
	var lines []int
	for source := range b.shown {
		if rest, found := strings.CutPrefix(source, file+":"); found {
			if line, err := strconv.Atoi(rest); err == nil {
				lines = append(lines, line)
			}
		}
	}
	slices.Sort(lines)
	return lines
}

// places names lines of a file, those without a gap between them together. What
// would be too long for a source is named by its first line.
func places(file string, lines []int) []string {
	var found []string
	for start := 0; start < len(lines); {
		end := start
		for end+1 < len(lines) && lines[end+1] == lines[end]+1 {
			end++
		}
		first := fmt.Sprintf("%s:%d", file, lines[start])
		if together := fmt.Sprintf("%s-%d", first, lines[end]); end > start && ValidSource(together) {
			first = together
		}
		found = append(found, first)
		start = end + 1
	}
	return found
}
