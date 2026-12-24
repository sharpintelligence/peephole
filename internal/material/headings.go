package material

import (
	"regexp"
	"strings"
)

var (
	markdownFile = regexp.MustCompile(`(?i)\.(?:md|mdx|markdown)$`)
	headingLine  = regexp.MustCompile(`^ {0,3}#{1,6}[ \t]+\S`)
	underline    = regexp.MustCompile(`^ {0,3}(?:=+|-+)\s*$`)
	notATitle    = regexp.MustCompile(`^(?:[\s>|]|[-*+]\s|\d+[.)]\s|---)`)
	codeFence    = regexp.MustCompile("^(?:[\\s>]|[-*+]\\s|\\d+[.)]\\s)*(`{3,}|~{3,})(.*)$")
)

// headings has for each line of a Markdown file the index of the nearest
// heading at or above it, or -1. It is nil for any other file.
type headings []int

func (h headings) above(index int) int {
	if h == nil {
		return -1
	}
	return h[index]
}

func (h headings) at(index int) bool { return h.above(index) == index }

// headingsOf finds the lines with the text of a heading, marked with # or
// underlined. What looks like one in a block of code is none, unless the block
// has no end.
func (n needles) headingsOf(name string, lines []string) headings {
	if !markdownFile.MatchString(name) {
		return nil
	}
	found := make(headings, len(lines))
	var open string
	var inCode []int
	block := 0
	for index, line := range lines {
		found[index] = -1
		fence, info := fenceIn(n.lookAt(line))
		isHeading := headingLine.MatchString(line)
		switch {
		case open != "" && strings.HasPrefix(fence, open) && strings.TrimSpace(info) == "":
			open, inCode, block = "", nil, index+1
		case open != "" && isHeading:
			inCode = append(inCode, index)
		case open != "":
		case fence != "":
			open = fence
		case strings.TrimSpace(line) == "":
			block = index + 1
		case isHeading:
			found[index] = index
			block = index + 1
		case index > block && underline.MatchString(line) && !notATitle.MatchString(lines[block]) && !notATitle.MatchString(lines[index-1]):
			found[index-1] = index - 1
			block = index + 1
		}
	}
	for _, index := range inCode {
		found[index] = index
	}
	nearest := -1
	for index := range found {
		nearest = max(nearest, found[index])
		found[index] = nearest
	}
	return found
}

// fenceIn returns the marks that begin or end a block of code, also in a list
// or a quotation, and what stands after them.
func fenceIn(line string) (marks, info string) {
	match := codeFence.FindStringSubmatch(line)
	if match == nil || match[1][0] == '`' && strings.Contains(match[2], "`") {
		return "", ""
	}
	return match[1], match[2]
}

// titleGoesOn reports whether a heading has more lines above the one that is
// shown, which only an underlined one can have.
func titleGoesOn(lines []string, heading int) bool {
	return heading > 0 && !headingLine.MatchString(lines[heading]) && strings.TrimSpace(lines[heading-1]) != "" && !headingLine.MatchString(lines[heading-1])
}
