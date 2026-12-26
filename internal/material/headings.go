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
	listItem     = regexp.MustCompile(`^(?:[-*+]|\d{1,9}[.)]) +`)
	quoteMarks   = regexp.MustCompile(`^(?:[\s>]|[-*+]\s|\d+[.)]\s)*`)
	codeFence    = regexp.MustCompile("^(`{3,}|~{3,})(.*)$")
)

const (
	tabWidth       = 4
	deepestMark    = 3
	commentBegins  = "<!--"
	commentEnds    = "-->"
	quotationBegin = ">"
)

// headings has for each line of a Markdown file the index of the nearest
// heading at or above it, or -1, and whether it is another line of an
// underlined heading. It is empty for any other file.
type headings struct {
	nearest []int
	title   []bool
}

func (h headings) above(index int) int {
	if h.nearest == nil {
		return -1
	}
	return h.nearest[index]
}

func (h headings) at(index int) bool { return h.above(index) == index }

// besides reports whether the line belongs to an underlined heading, but is not
// the last line of its text.
func (h headings) besides(index int) bool { return h.title != nil && h.title[index] }

// hidden is a block of code or a comment that has not ended. It ends at the
// latest with the quotation or the list item in which it began.
type hidden struct {
	marks    string
	quoted   bool
	column   int
	headings []int
}

func (h hidden) isLeftBy(line string) bool {
	text := strings.TrimLeft(line, " ")
	if h.quoted {
		return !strings.HasPrefix(text, quotationBegin)
	}
	return strings.TrimSpace(text) != "" && len(line)-len(text) < h.column
}

func (h hidden) endsWith(line string) bool {
	if h.marks == commentBegins {
		end := strings.LastIndex(line, commentEnds)
		return end >= 0 && !strings.Contains(line[end:], commentBegins)
	}
	text := strings.TrimLeft(line, " ")
	if h.quoted {
		text = strings.TrimLeft(text, "> ")
	} else if len(line)-len(text)-h.column > deepestMark {
		return false
	}
	marks, info := fenceIn(text)
	return strings.HasPrefix(marks, h.marks) && strings.TrimSpace(info) == ""
}

// headingsOf finds the lines with the text of a heading, marked with # or
// underlined. What looks like one in a block of code or a comment is none,
// unless that has no end.
func (n needles) headingsOf(name string, lines []string) headings {
	if !markdownFile.MatchString(name) {
		return headings{}
	}
	found := headings{nearest: make([]int, len(lines)), title: make([]bool, len(lines))}
	var open *hidden
	var items []int
	block := 0
	for index, line := range lines {
		found.nearest[index] = -1
		isHeading := headingLine.MatchString(line)
		spaced := withoutTabs(n.lookAt(line))
		if open != nil && open.isLeftBy(spaced) {
			open, block = nil, index
		}
		if open != nil {
			switch {
			case open.endsWith(spaced):
				open, block = nil, index+1
			case isHeading:
				open.headings = append(open.headings, index)
			}
			continue
		}
		if strings.TrimSpace(line) == "" {
			block = index + 1
			continue
		}
		var text string
		items, text = enter(items, spaced)
		if open = hiddenFrom(items, text); open != nil {
			if open.marks == commentBegins && open.endsWith(text) {
				open, block = nil, index+1
			}
			continue
		}
		switch {
		case isHeading:
			found.nearest[index] = index
			block = index + 1
		case index > block && underline.MatchString(line) && !notATitle.MatchString(lines[block]) && !notATitle.MatchString(lines[index-1]):
			found.nearest[index-1] = index - 1
			for part := block; part <= index; part++ {
				found.title[part] = part != index-1
			}
			block = index + 1
		}
	}
	if open != nil {
		for _, index := range open.headings {
			found.nearest[index] = index
		}
	}
	nearest := -1
	for index := range found.nearest {
		nearest = max(nearest, found.nearest[index])
		found.nearest[index] = nearest
	}
	return found
}

// enter follows a line with text out of the list items that it leaves and into
// those that it begins. Each is the column where its text begins. It returns
// what stands after their marks, or nothing if that is indented so far that it
// has no marks.
func enter(items []int, line string) (within []int, text string) {
	text = strings.TrimLeft(line, " ")
	column := len(line) - len(text)
	for len(items) > 0 && column < items[len(items)-1] {
		items = items[:len(items)-1]
	}
	for {
		if column-innermost(items) > deepestMark {
			return items, ""
		}
		mark := listItem.FindString(text)
		if mark == "" {
			return items, text
		}
		begin := column + len(mark)
		if spaces := len(mark) - len(strings.TrimRight(mark, " ")); spaces > deepestMark+1 {
			begin -= spaces - 1
		}
		items = append(items, begin)
		column, text = column+len(mark), text[len(mark):]
	}
}

func innermost(items []int) int {
	if len(items) == 0 {
		return 0
	}
	return items[len(items)-1]
}

// hiddenFrom returns the block of code or the comment that begins with this
// text of a line in these list items, if one does.
func hiddenFrom(items []int, text string) *hidden {
	begun := hidden{column: innermost(items), quoted: strings.HasPrefix(text, quotationBegin)}
	if strings.HasPrefix(text, commentBegins) {
		begun.marks = commentBegins
		return &begun
	}
	if begun.quoted {
		text = text[len(quoteMarks.FindString(text)):]
	}
	if begun.marks, _ = fenceIn(text); begun.marks == "" {
		return nil
	}
	return &begun
}

// fenceIn returns the marks that begin or end a block of code and what stands
// after them.
func fenceIn(text string) (marks, info string) {
	match := codeFence.FindStringSubmatch(text)
	if match == nil || match[1][0] == '`' && strings.Contains(match[2], "`") {
		return "", ""
	}
	return match[1], match[2]
}

// withoutTabs writes the tabs before the text of a line, also those between
// marks, as spaces.
func withoutTabs(line string) string {
	marks := len(line) - len(strings.TrimLeft(line, " \t>-*+.)0123456789"))
	if !strings.Contains(line[:marks], "\t") {
		return line
	}
	var spaced strings.Builder
	for _, mark := range line[:marks] {
		if mark != '\t' {
			spaced.WriteRune(mark)
			continue
		}
		spaced.WriteString(strings.Repeat(" ", tabWidth-spaced.Len()%tabWidth))
	}
	return spaced.String() + line[marks:]
}
