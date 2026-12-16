package material

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"errors"
	"io"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	maxUnpackedBytes   = 1 << 30
	maxSearchedFile    = 16 << 20
	maxMentionBytes    = 128 << 10
	maxMentionsPerFile = 100
	maxMentionLine     = 300
	contextLines       = 3
	shortestName       = 4
	versionComponents  = 3
	attributesFile     = ".gitattributes"
	modulesFile        = ".gitmodules"
	leftOutOfArchive   = "export-ignore"

	mentionsTooLarge  = "a file is too large to search"
	mentionsUnpacked  = "the repository is too large to search completely"
	mentionsSecret    = "a file that mentions an update may hold secrets and is not shown"
	mentionsBinary    = "a file that mentions an update is not text and is not shown"
	mentionsCut       = "a file mentions an update on more lines than are shown"
	mentionsLeftOut   = "there are more files that mention an update than are shown"
	mentionsLineCut   = "a line that mentions an update is cut"
	mentionsExcluded  = "the repository leaves files out of its archive"
	mentionsSubmodule = "the files of a submodule were not searched"
)

// relevance orders lines: what still names the old version or digest is most
// likely a pin that was left behind.
type relevance int

const (
	unrelated relevance = iota
	namedByPart
	namedInFull
	namesOldContent
)

type needles map[relevance][]string

func needlesFor(updates []facts.Update) needles {
	wanted := needles{}
	add := func(level relevance, text string) { wanted[level] = append(wanted[level], strings.ToLower(text)) }
	for _, update := range updates {
		if update.Indirect {
			continue
		}
		add(namedInFull, update.Package)
		if registry, rest, found := strings.Cut(update.Package, "/"); found && strings.Contains(registry, ".") && strings.Contains(rest, "/") {
			add(namedInFull, rest)
		}
		if update.OldDigest != "" {
			add(namesOldContent, update.OldDigest)
		}
		if name := path.Base(update.Package); len(name) >= shortestName {
			add(namedByPart, name)
		}
		if old := strings.TrimPrefix(update.OldVersion, "v"); len(strings.Split(old, ".")) >= versionComponents {
			add(namesOldContent, old)
		}
	}
	return wanted
}

func (n needles) relevanceOf(text string) relevance {
	text = strings.ToLower(text)
	for level := namesOldContent; level > unrelated; level-- {
		if slices.ContainsFunc(n[level], func(name string) bool { return strings.Contains(text, name) }) {
			return level
		}
	}
	return unrelated
}

type fileMentions struct {
	path      string
	relevance relevance
	lines     []review.Mention
}

func addMentions(material *review.Material, archive []byte, updates []facts.Update) error {
	unpacked, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	limited := &io.LimitedReader{R: unpacked, N: maxUnpackedBytes}
	files := tar.NewReader(limited)
	wanted := needlesFor(updates)
	var found []fileMentions
	for {
		header, err := files.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil && limited.N <= 0 {
			material.Miss(review.MentionsSection, mentionsUnpacked, "")
			break
		}
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		_, name, _ := strings.Cut(header.Name, "/")
		if header.Size > maxSearchedFile {
			material.Miss(review.MentionsSection, mentionsTooLarge, name)
			continue
		}
		content, err := io.ReadAll(files)
		if err != nil {
			return err
		}
		if mentions := search(material, name, content, wanted); mentions.relevance > unrelated {
			found = append(found, mentions)
		}
	}
	keepMostRelevant(material, found)
	return nil
}

func keepMostRelevant(material *review.Material, found []fileMentions) {
	slices.SortStableFunc(found, func(first, second fileMentions) int {
		return cmp.Or(cmp.Compare(second.relevance, first.relevance), strings.Compare(first.path, second.path))
	})
	used := 0
	for _, file := range found {
		size := 0
		for _, line := range file.lines {
			size += len(line.Path) + len(line.Text)
		}
		if used+size > maxMentionBytes {
			material.Miss(review.MentionsSection, mentionsLeftOut, file.path)
			continue
		}
		used += size
		material.Mentions = append(material.Mentions, file.lines...)
	}
}

func search(material *review.Material, name string, content []byte, wanted needles) fileMentions {
	found := fileMentions{path: name}
	switch path.Base(name) {
	case attributesFile:
		if bytes.Contains(content, []byte(leftOutOfArchive)) {
			material.Miss(review.MentionsSection, mentionsExcluded, name)
		}
	case modulesFile:
		material.Miss(review.MentionsSection, mentionsSubmodule, name)
	}
	level := wanted.relevanceOf(string(content))
	if level == unrelated {
		return found
	}
	if policy.HoldsSecrets(name) {
		material.Miss(review.MentionsSection, mentionsSecret, name)
		return found
	}
	if bytes.IndexByte(content, 0) >= 0 || !utf8.Valid(content) {
		material.Miss(review.MentionsSection, mentionsBinary, name)
		return found
	}
	found.relevance = level
	lines := strings.Split(string(content), "\n")
	for _, index := range chooseLines(material, name, lines, wanted) {
		text, whole := clip(review.Visible(strings.TrimSuffix(lines[index], "\r")))
		if !whole && wanted.relevanceOf(lines[index]) > unrelated {
			material.Miss(review.MentionsSection, mentionsLineCut, name)
		}
		found.lines = append(found.lines, review.Mention{Path: review.Visible(name), Line: index + 1, Text: text})
	}
	return found
}

// chooseLines returns the numbers of the lines to show, in order. Lines that
// name the update in full or its old content come with the lines around them.
func chooseLines(material *review.Material, name string, lines []string, wanted needles) []int {
	byRelevance := map[relevance][]int{}
	total := 0
	for index, line := range lines {
		if level := wanted.relevanceOf(line); level > unrelated {
			byRelevance[level] = append(byRelevance[level], index)
			total++
		}
	}
	if total > maxMentionsPerFile {
		material.Miss(review.MentionsSection, mentionsCut, name)
	}
	left := maxMentionsPerFile
	shown := map[int]bool{}
	for level := namesOldContent; level > unrelated; level-- {
		around := contextLines
		if level == namedByPart {
			around = 0
		}
		hits := byRelevance[level]
		hits = hits[:min(left, len(hits))]
		left -= len(hits)
		for _, hit := range hits {
			for index := max(0, hit-around); index <= min(len(lines)-1, hit+around); index++ {
				shown[index] = true
			}
		}
	}
	chosen := make([]int, 0, len(shown))
	for index := range shown {
		chosen = append(chosen, index)
	}
	slices.Sort(chosen)
	return chosen
}

func clip(line string) (clipped string, whole bool) {
	if len(line) <= maxMentionLine {
		return line, true
	}
	return strings.ToValidUTF8(line[:maxMentionLine], "") + "…", false
}
