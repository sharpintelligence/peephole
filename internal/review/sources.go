package review

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	lineOrRange  = regexp.MustCompile(`^([1-9][0-9]{0,8})(?:-([1-9][0-9]{0,8}))?$`)
	placeInList  = regexp.MustCompile(`^(.+?):([1-9][0-9-]*(?:\s*,\s*[1-9][0-9-]*)*)$`)
	placeToPlace = regexp.MustCompile(`^(.+):([1-9][0-9]*)-(.+):([1-9][0-9]*)$`)
)

// find returns what a source points to among what the prompt shows, each in the
// form of a source. Agents write the same place in several ways: several lines
// of one file in a list, a range that begins or ends at a line that is not
// shown, words after the place, or only the name of the file. The last one
// stands for all of its lines that are shown, and is left out if exact is set.
// Nothing is found if the source points to something that is not shown.
func (b Brief) find(source string, exact bool) []string {
	source = RestoreSource(strings.TrimSpace(source))
	if b.shows(source) {
		return []string{source}
	}
	place, _, _ := strings.Cut(source, " ")
	for _, candidate := range slices.Compact([]string{source, place}) {
		if b.shows(candidate) {
			return []string{candidate}
		}
		if match := placeToPlace.FindStringSubmatch(candidate); match != nil && match[1] == match[3] {
			candidate = match[1] + ":" + match[2] + "-" + match[4]
		}
		if match := placeInList.FindStringSubmatch(candidate); match != nil {
			if found := b.findLines(match[1], strings.Split(match[2], ",")); found != nil {
				return found
			}
		}
		if lines := b.linesOf(candidate); len(lines) > 0 && !exact {
			return []string{span(candidate, lines)}
		}
	}
	return nil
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
		found = append(found, span(file, inside))
	}
	return found
}

// linesOf returns the lines of a file that the prompt shows, in order.
func (b Brief) linesOf(file string) []int {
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

func span(file string, lines []int) string {
	if first, last := lines[0], lines[len(lines)-1]; first != last {
		return fmt.Sprintf("%s:%d-%d", file, first, last)
	}
	return fmt.Sprintf("%s:%d", file, lines[0])
}
