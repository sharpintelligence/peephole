package replay

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	statusModified = "modified"
	statusAdded    = "added"
	statusRemoved  = "removed"
	statusRenamed  = "renamed"
	statusCopied   = "copied"

	fileHeader      = "diff --git "
	oldPrefix       = "a/"
	newPrefix       = "b/"
	renameFrom      = "rename from "
	renameTo        = "rename to "
	copyFrom        = "copy from "
	copyTo          = "copy to "
	newFileMode     = "new file mode "
	deletedFileMode = "deleted file mode "
	oldMode         = "old mode "
	newMode         = "new mode "
	noFile          = "/dev/null"
	noNewline       = `\`
	unsafeInPath    = "\"\\\n\r\t"
)

var (
	// ErrDiff means change.diff is not a complete diff in git's format.
	ErrDiff = errors.New("malformed " + DiffName)

	hunkHeader     = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)
	indexLine      = regexp.MustCompile(`^index [0-9a-f]+\.\.[0-9a-f]+ ([0-7]{6})$`)
	ignoredHeaders = []string{"index ", "similarity index ", "dissimilarity index ", "Binary files ", "--- ", "+++ "}
)

type hunk struct {
	oldStart, newStart int
	lines              []string
}

type changedFile struct {
	change.File
	oldMode, newMode string
	hunks            []hunk
}

// regular reports whether the file is neither a link nor a submodule.
func (f *changedFile) regular() bool {
	return github.TreeEntry{Mode: f.newMode}.Regular()
}

func malformed(path, format string, values ...any) error {
	return fmt.Errorf("%w: %s: %s", ErrDiff, path, fmt.Sprintf(format, values...))
}

func parseDiff(text string) ([]changedFile, error) {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	var files []changedFile
	for index := 0; index < len(lines); {
		rest, found := strings.CutPrefix(lines[index], fileHeader)
		if !found {
			return nil, fmt.Errorf("%w: line %d is not the start of a file", ErrDiff, index+1)
		}
		file := changedFile{File: change.File{Path: samePath(rest), Status: statusModified}, oldMode: github.ModeFile, newMode: github.ModeFile}
		index++
		for index < len(lines) && !hunkHeader.MatchString(lines[index]) && !strings.HasPrefix(lines[index], fileHeader) {
			if err := file.readHeader(lines[index]); err != nil {
				return nil, err
			}
			index++
		}
		if file.Path == "" || strings.ContainsAny(file.Path, unsafeInPath) {
			return nil, malformed(rest, "the path cannot be read; write the diff with core.quotePath=false")
		}
		start := index
		for index < len(lines) && !strings.HasPrefix(lines[index], fileHeader) {
			next, err := file.readHunk(lines, index)
			if err != nil {
				return nil, err
			}
			index = next
		}
		file.Patch = strings.Join(lines[start:index], "\n")
		files = append(files, file)
	}
	return files, nil
}

// samePath reads "a/path b/path", which is only unambiguous when both are equal.
func samePath(pair string) string {
	half := len(pair) / 2
	if len(pair)%2 == 0 {
		return ""
	}
	before, isOld := strings.CutPrefix(pair[:half], oldPrefix)
	after, isNew := strings.CutPrefix(pair[half+1:], newPrefix)
	if !isOld || !isNew || before != after {
		return ""
	}
	return before
}

func (f *changedFile) readHeader(line string) error {
	for prefix, apply := range map[string]func(string){
		newFileMode:     func(mode string) { f.Status, f.newMode = statusAdded, mode },
		deletedFileMode: func(string) { f.Status = statusRemoved },
		oldMode:         func(mode string) { f.oldMode = mode },
		newMode:         func(mode string) { f.newMode = mode },
		renameFrom:      func(path string) { f.Status, f.Previous = statusRenamed, path },
		copyFrom:        func(path string) { f.Status, f.Previous = statusCopied, path },
		renameTo:        func(path string) { f.Path = path },
		copyTo:          func(path string) { f.Path = path },
	} {
		if value, found := strings.CutPrefix(line, prefix); found {
			apply(value)
			return nil
		}
	}
	if match := indexLine.FindStringSubmatch(line); match != nil {
		f.oldMode, f.newMode = match[1], match[1]
		return nil
	}
	for _, prefix := range ignoredHeaders {
		if strings.HasPrefix(line, prefix) {
			return nil
		}
	}
	return malformed(f.Path, "unexpected line %q", line)
}

// readHunk reads exactly the lines its header announces, so that a shortened
// diff is noticed.
func (f *changedFile) readHunk(lines []string, index int) (int, error) {
	match := hunkHeader.FindStringSubmatch(lines[index])
	if match == nil {
		return 0, malformed(f.Path, "unexpected line %q", lines[index])
	}
	current := hunk{oldStart: number(match[1]), newStart: number(match[3])}
	oldLeft, newLeft := length(match[2]), length(match[4])
	for index++; oldLeft > 0 || newLeft > 0; index++ {
		if index == len(lines) || lines[index] == "" {
			return 0, malformed(f.Path, "a hunk is shorter than its header says")
		}
		switch lines[index][0] {
		case ' ':
			oldLeft, newLeft = oldLeft-1, newLeft-1
		case '-':
			oldLeft--
		case '+':
			newLeft--
		case noNewline[0]:
		default:
			return 0, malformed(f.Path, "unexpected line %q", lines[index])
		}
		current.lines = append(current.lines, lines[index])
	}
	if oldLeft < 0 || newLeft < 0 {
		return 0, malformed(f.Path, "a hunk is longer than its header says")
	}
	if index < len(lines) && strings.HasPrefix(lines[index], noNewline) {
		current.lines = append(current.lines, lines[index])
		index++
	}
	f.hunks = append(f.hunks, current)
	return index, nil
}

func number(text string) int {
	value, _ := strconv.Atoi(text)
	return value
}

func length(text string) int {
	if text == "" {
		return 1
	}
	return number(text)
}

// before undoes the hunks on the content after the change. It fails when that
// content is not what the diff leads to.
func (f *changedFile) before(after string) (string, error) {
	lines := strings.Split(after, "\n")
	var earlier []string
	position := 0
	endsWithNewline := strings.HasSuffix(after, "\n")
	for _, part := range f.hunks {
		start := max(part.newStart-1, 0)
		if !part.hasNewLines() {
			start = part.newStart
		}
		if start < position || start > len(lines) {
			return "", malformed(f.Path, "the hunks do not fit the file")
		}
		earlier = append(earlier, lines[position:start]...)
		position = start
		previous := byte(' ')
		for _, line := range part.lines {
			if line[0] == noNewline[0] {
				switch previous {
				case '-':
					endsWithNewline = false
				case '+':
					endsWithNewline = true
				}
				continue
			}
			previous = line[0]
			if line[0] == '-' {
				earlier = append(earlier, line[1:])
				continue
			}
			if position >= len(lines) || strings.TrimSuffix(lines[position], "\r") != strings.TrimSuffix(line[1:], "\r") {
				return "", malformed(f.Path, "line %d of the repository is not what the diff says", position+1)
			}
			if line[0] == ' ' {
				earlier = append(earlier, lines[position])
			}
			position++
		}
	}
	return finish(append(earlier, lines[position:]...), endsWithNewline), nil
}

func (h hunk) hasNewLines() bool {
	for _, line := range h.lines {
		if line[0] == ' ' || line[0] == '+' {
			return true
		}
	}
	return false
}

func finish(lines []string, endsWithNewline bool) string {
	text := strings.TrimSuffix(strings.Join(lines, "\n"), "\n")
	if endsWithNewline && text != "" {
		return text + "\n"
	}
	return text
}

func formatDiff(files []change.File) (string, error) {
	var text strings.Builder
	for _, file := range files {
		before, after := oldPrefix+file.Path, newPrefix+file.Path
		header := ""
		switch file.Status {
		case statusModified:
		case statusAdded:
			header, before = newFileMode+github.ModeFile+"\n", noFile
		case statusRemoved:
			header, after = deletedFileMode+github.ModeFile+"\n", noFile
		case statusRenamed:
			header, before = renameFrom+file.Previous+"\n"+renameTo+file.Path+"\n", oldPrefix+file.Previous
		case statusCopied:
			header, before = copyFrom+file.Previous+"\n"+copyTo+file.Path+"\n", oldPrefix+file.Previous
		default:
			return "", fmt.Errorf("%s: the change %q cannot be recorded", file.Path, file.Status)
		}
		if strings.ContainsAny(file.Path+file.Previous, unsafeInPath) {
			return "", fmt.Errorf("%q: the path cannot be recorded", file.Path)
		}
		first := oldPrefix + file.Path
		if file.Previous != "" {
			first = oldPrefix + file.Previous
		}
		text.WriteString(fileHeader + first + " " + newPrefix + file.Path + "\n" + header)
		if file.Patch != "" {
			text.WriteString("--- " + before + "\n+++ " + after + "\n" + strings.TrimSuffix(file.Patch, "\n") + "\n")
		}
	}
	return text.String(), nil
}
