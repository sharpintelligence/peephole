package change

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	hunkPrefix      = "@@ "
	noNewlinePrefix = `\`
)

type operation byte

const (
	contextLine operation = ' '
	addedLine   operation = '+'
	removedLine operation = '-'
)

type line struct {
	operation operation
	text      string
}

type hunk []line

var (
	errNoPatch       = errors.New("no diff available")
	errMalformed     = errors.New("malformed diff")
	errCountMismatch = errors.New("diff is cut short")

	secretMarker = regexp.MustCompile(`ENC\[[A-Z0-9_]+,|\$ANSIBLE_VAULT;|-----BEGIN [A-Z ]+-----|^\s*(?:"?sops"?):\s*\{?\s*$|kind:\s*["']?(?:Sealed)?Secret["']?\s*$|AGE-SECRET-KEY-`)
)

func parsePatch(file File) ([]hunk, error) {
	if file.Patch == "" {
		return nil, errNoPatch
	}
	var hunks []hunk
	added, removed := 0, 0
	for text := range strings.SplitSeq(file.Patch, "\n") {
		switch {
		case strings.HasPrefix(text, hunkPrefix):
			hunks = append(hunks, nil)
			continue
		case strings.HasPrefix(text, noNewlinePrefix), text == "":
			continue
		case len(hunks) == 0:
			return nil, errMalformed
		}
		parsed := line{operation: operation(text[0]), text: strings.TrimSuffix(text[1:], "\r")}
		switch parsed.operation {
		case addedLine:
			added++
		case removedLine:
			removed++
		case contextLine:
		default:
			return nil, errMalformed
		}
		hunks[len(hunks)-1] = append(hunks[len(hunks)-1], parsed)
	}
	if added != file.Additions || removed != file.Deletions {
		return nil, fmt.Errorf("%w: %d added and %d removed lines, want %d and %d", errCountMismatch, added, removed, file.Additions, file.Deletions)
	}
	return hunks, nil
}

func holdsSecret(hunks []hunk) bool {
	for _, lines := range hunks {
		for _, candidate := range lines {
			if secretMarker.MatchString(candidate.text) {
				return true
			}
		}
	}
	return false
}

func (h hunk) side(changed operation) hunk {
	var side hunk
	for _, candidate := range h {
		if candidate.operation == contextLine || candidate.operation == changed {
			side = append(side, candidate)
		}
	}
	return side
}

func (h hunk) changedBlocks() []changedBlock {
	var blocks []changedBlock
	open := false
	for index, candidate := range h {
		if candidate.operation == contextLine {
			open = false
			continue
		}
		if !open {
			blocks = append(blocks, changedBlock{})
			open = true
		}
		block := &blocks[len(blocks)-1]
		if candidate.operation == addedLine {
			block.added = append(block.added, index)
		} else {
			block.removed = append(block.removed, index)
		}
	}
	return blocks
}

type changedBlock struct {
	added   []int
	removed []int
}
